"""Canonical ReviewSensei configuration: bounded YAML, typed schema, resolution.

The repository-root ``.reviewsensei.yml`` file owns product policy. Its
inference selection is below explicitly selected shared ``.sensei.yml``
routing and environment/invocation overrides. Live operations require an
explicit route; fixed adapter capabilities do not select a provider or model.
The bounded, dependency-free YAML subset never expands environment values.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence
from urllib.parse import urlsplit

from .api_work import DEFAULT_API_REQUEST_LIMIT, MAX_API_REQUEST_LIMIT
from .budgets import MAX_TOTAL_OUTPUT_BYTES, ReviewWorkBudgets
from .decision_configuration import DecisionConfiguration
from .errors import ProviderError, ReviewInputError
from .llm_capability_data import CHAT_PROFILE, capability_catalog_sha256
from .llm_routing import (
    OPTION_ID,
    SHARED_ROUTING_FILENAME,
    STAGE_ID,
    LLMRouteError,
    RouteLayer,
    RouteValue,
    SharedRoutes,
    options_apply_to_route,
    parse_limits,
    parse_shared_routes,
    resolve_limits,
    resolve_route,
    review_environment_layers,
)
from .ollama_model import is_ollama_cloud_tag
from .outcomes import (
    DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS,
    RESOURCE_BUDGET_TIMEOUT_MS_CEILING,
    ResourceBudget,
)
from .provider_config import (
    DEFAULT_CLOUD_BASE_URL,
    DEFAULT_LOCAL_BASE_URL,
    DEFAULT_OPENAI_BASE_URL,
    DEFAULT_OPENROUTER_UPSTREAM,
    hosted_openrouter_upstream,
    published_hosted_openrouter_models,
)
from .providers.gemini import (
    GEMINI_BASE_URL,
    require_gemini_endpoint,
    valid_gemini_model,
)
from .providers.native_cli import (
    NATIVE_CLI_BACKENDS,
    native_cli_effort,
    native_cli_endpoint,
)
from .providers.openai_compatible import (
    OPENAI_CHAT_BACKENDS,
    is_allowlisted_openai_compatible_endpoint,
    require_openai_chat_endpoint,
    supports_first_party_chat_endpoint,
    validate_openai_compatible_endpoint,
)
from .providers.openai_reasoning import openai_chat_reasoning_effort
from .providers.openrouter import (
    DEFAULT_OPENROUTER_BASE_URL,
    OpenRouterRoutingPolicy,
    is_allowlisted_openrouter_endpoint,
)
from .role_routing import (
    AutofixConfiguration,
    autofix_configuration,
    expand_role_routing,
    validate_core_role_credentials,
)
from .stage_limits import (
    LIMIT_FIELDS,
    MAX_EXACT_INTEGER,
    TIMEOUT_SECONDS_CEILING,
    StageLimits,
)
from .validation import (
    DEFAULT_TOTAL_WORK_MAX_PROVIDER_CALLS,
    MAX_PROVIDER_CALL_RESERVE,
    TOTAL_WORK_MAX_PROVIDER_CALLS_CEILING,
    read_bounded_utf8,
)

SUPPORTED_SCHEMA_VERSION = 1
DEFAULT_CONFIG_FILENAME = ".reviewsensei.yml"
CONVENTIONAL_DIRECTORY_NAME = ".reviewsensei"
STAGES_DIRECTORY_NAME = "stages"
STAGE_OVERLAYS_DIRECTORY_NAME = "stage-overlays"
CATEGORIES_DIRECTORY_NAME = "categories"

MAX_CONFIG_BYTES = 65_536
MAX_CONFIG_LINES = 2_000
MAX_CONFIG_DEPTH = 8
MAX_SCALAR_BYTES = 4_096
MAX_SEQUENCE_ITEMS = 128
MAX_KEY_BYTES = 64
MAX_ECHO_BYTES = 64

SYMBOL_CONTEXT_MAX_FILES_CEILING = 16
SYMBOL_CONTEXT_MAX_BYTES_CEILING = 128 * 1024
SYMBOL_CONTEXT_MAX_DEPTH_CEILING = 1

REVIEW_POLICIES = ("auto-approve", "blocking", "advisory")
LEARNING_MODES = ("disabled", "proposals", "pull-requests")
ARTIFACT_MODES = ("none", "diagnostics")
OPERATION_ENTRY_MODES = ("enabled", "disabled")
PUBLICATION_INVENTORIES = ("legacy", "complete")
REVIEW_QUALITIES = ("current", "balanced", "high-signal")
REVIEW_FIELDS = ("quality",)

_KEY_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")
_INTEGER_PATTERN = re.compile(r"^-?\d+$")
_FLOAT_PATTERN = re.compile(r"^-?\d+\.\d+$")
_OLLAMA_MODEL_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]+$")
_OPENROUTER_MODEL_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$")
_CREDENTIAL_ENV_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_RETIRED_REPLACEMENT_PATTERN = re.compile(r"^[a-z][a-z0-9_.]*$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_OPENAI_DEFAULT_HOSTNAME = "api.openai.com"

ROOT_FIELDS = (
    "routing",
    "integrations",
    "decision",
    "workspace",
    "schema",
    "api_request_limit",
    "inference",
    "github",
    "review",
    "advanced",
)
WORKSPACE_FIELDS = ("root",)
INFERENCE_FIELDS = ("backend", "model")
GITHUB_FIELDS = (
    "automatic_reviews",
    "writes",
    "reviews",
    "mentions",
    "learning",
    "artifacts",
    "operation_entry",
    "publication_inventory",
)
ADVANCED_FIELDS = (
    "endpoint",
    "routing",
    "context",
    "egress",
    "large_changes",
    "resources",
    "review_work",
    "generated_mirrors",
)
GENERATED_MIRROR_RULE_FIELDS = (
    "canonical_sources",
    "mirror_paths",
    "generator_sources",
    "generator_command",
    "timeout_seconds",
)
GENERATED_MIRROR_MAX_RULES = 16
GENERATED_MIRROR_MAX_PATHS = 64
GENERATED_MIRROR_MAX_COMMAND_TOKENS = 32
GENERATED_MIRROR_DEFAULT_TIMEOUT_SECONDS = 30
GENERATED_MIRROR_MAX_TIMEOUT_SECONDS = 120
ENDPOINT_FIELDS = ("base_url", "allow_custom_endpoint", "credential_env")
ROUTING_FIELDS = ("upstream_provider",)
CONTEXT_FIELDS = ("symbol_context", "supplemental_documents", "targeted_diff_evidence")
SYMBOL_CONTEXT_FIELDS = (
    "enabled",
    "allowed_paths",
    "max_files",
    "max_bytes",
    "max_depth",
)
SUPPLEMENTAL_DOCUMENTS_FIELDS = (
    "version_only_action_updates",
    "guidance_paths",
)
SUPPLEMENTAL_GUIDANCE_PATHS_CEILING = 64
EGRESS_FIELDS = ("allow_data_egress",)
LARGE_CHANGE_FIELDS = ("orchestrate",)
RESOURCE_FIELDS = (
    *LIMIT_FIELDS,
    "max_provider_calls",
    "review_deadline_seconds",
    "provider_call_reserve",
)
REVIEW_WORK_FIELDS = (
    "mode",
    "batch_diff_bytes",
    "batch_prompt_bytes",
    "max_total_output_bytes",
    "assessment_planning_tokens",
    "assessment_framing_tokens",
    "assessment_tokens_per_finding",
)

RETIRED_FIELDS: Mapping[str, str] = {
    "provider": "inference.backend",
    "backend": "inference.backend",
    "model": "inference.model",
    "local_model": "inference.model",
    "cloud_model": "inference.model",
    "provider_mode": "inference.backend (use 'local-ollama' or 'cloud-ollama')",
    "provider_profile": (
        "select inference.backend and set the advanced.endpoint fields"
    ),
    "base_url": "advanced.endpoint.base_url",
    "cloud_base_url": "advanced.endpoint.base_url",
    "review_mode": (
        "one evidence-focused pipeline is the only engine; integration policy is "
        "github.reviews"
    ),
    "auto_review": "github.automatic_reviews",
    "github_writes": "github.writes",
    "auto_approve": "github.reviews",
    "mention_replies": "github.mentions",
    "learning_proposals": "github.learning: proposals",
    "learning_prs": "github.learning: pull-requests",
    "upload_artifacts": "github.artifacts: diagnostics",
    "version": "release/installer identity; the configuration version is 'schema'",
    "setup_version": "release/installer identity; the configuration version is 'schema'",
    "reviewsensei_version": "release/installer identity; remove it",
    "stages_dir": ".reviewsensei/stages/",
    "categories_dir": ".reviewsensei/categories/",
    "learning_root": "the repository checkout that contains .reviewsensei.yml",
}

RETIRED_ENVIRONMENT_SETTINGS: Mapping[str, str] = {
    "REVIEWSENSEI_PROVIDER_MODE": (
        "select inference.backend ('local-ollama' or 'cloud-ollama') or set "
        "REVIEWSENSEI_PROVIDER"
    ),
    "OLLAMA_MODEL": "set inference.model in .reviewsensei.yml or REVIEWSENSEI_MODEL",
    "REVIEWSENSEI_LOCAL_MODEL": (
        "set inference.model in .reviewsensei.yml or REVIEWSENSEI_MODEL"
    ),
    "REVIEWSENSEI_CLOUD_MODEL": (
        "set inference.model in .reviewsensei.yml or REVIEWSENSEI_MODEL"
    ),
}
RETIRED_BEHAVIOR_ENVIRONMENT_SETTINGS: Mapping[str, str] = {
    # Managed repository variables, reported once per hosted run by the
    # reusable workflow, and process settings reported by `config validate`.
    "AUTO_APPROVE": "set github.reviews in .reviewsensei.yml",
    "AUTO_REVIEW": "set github.automatic_reviews in .reviewsensei.yml",
    "GITHUB_WRITES": "set github.writes in .reviewsensei.yml",
    "MENTION_REPLIES": "set github.mentions in .reviewsensei.yml",
    "OPENROUTER_UPSTREAM_PROVIDER": (
        "set advanced.routing.upstream_provider in .reviewsensei.yml"
    ),
    "REVIEWSENSEI_AUTO_APPROVE": "set github.reviews in .reviewsensei.yml",
    "REVIEWSENSEI_AUTO_REVIEW": "set github.automatic_reviews in .reviewsensei.yml",
    "REVIEWSENSEI_CATEGORIES_DIR": (
        "place category JSON files under .reviewsensei/categories/"
    ),
    "REVIEWSENSEI_GITHUB_WRITES": "set github.writes in .reviewsensei.yml",
    "REVIEWSENSEI_LEARNING_PRS": (
        "set github.learning: pull-requests in .reviewsensei.yml"
    ),
    "REVIEWSENSEI_LEARNING_PROPOSALS": "set github.learning in .reviewsensei.yml",
    "REVIEWSENSEI_MENTION_REPLIES": "set github.mentions in .reviewsensei.yml",
    "REVIEWSENSEI_PROVIDER_PROFILE": (
        "select inference.backend and set the advanced.endpoint fields in "
        ".reviewsensei.yml"
    ),
    "REVIEWSENSEI_REVIEW_MODE": (
        "one evidence-focused pipeline is the only engine; set github.reviews"
    ),
    "REVIEWSENSEI_STAGES_DIR": "place stage JSON files under .reviewsensei/stages/",
    "REVIEWSENSEI_UPLOAD_ARTIFACTS": (
        "set github.artifacts: diagnostics in .reviewsensei.yml"
    ),
    "REVIEWSENSEI_VERSION": "release/installer identity; remove it",
}
# Provider variables the canonical review resolver deliberately does not
# consult: a review resolves its backend, model, endpoint, and timeout from the
# command line, the two documented overrides, the configuration file, and the
# packaged defaults only.  Installed workflows and older local scripts still
# export these names, so a review warns when one is present instead of silently
# resolving a different inference configuration than the caller declared.
IGNORED_PROVIDER_ENVIRONMENT_SETTINGS: Mapping[str, str] = {
    "REVIEWSENSEI_PROVIDER_MODE": (
        "select inference.backend ('local-ollama' or 'cloud-ollama') or set "
        "REVIEWSENSEI_PROVIDER"
    ),
    "OLLAMA_MODEL": "pass --model or set inference.model",
    "REVIEWSENSEI_LOCAL_MODEL": "pass --model or set inference.model",
    "REVIEWSENSEI_CLOUD_MODEL": "pass --model or set inference.model",
    "OPENROUTER_MODEL": "pass --model or set inference.model",
    "OLLAMA_BASE_URL": "pass --base-url or set advanced.endpoint.base_url",
    "OPENAI_BASE_URL": "pass --base-url or set advanced.endpoint.base_url",
    "OPENROUTER_BASE_URL": "pass --base-url or set advanced.endpoint.base_url",
    "OLLAMA_TIMEOUT_SECONDS": (
        "pass --timeout-seconds or set advanced.resources.timeout_seconds"
    ),
    "OPENAI_TIMEOUT_SECONDS": (
        "pass --timeout-seconds or set advanced.resources.timeout_seconds"
    ),
    "REVIEWSENSEI_OPENAI_TIMEOUT_SECONDS": (
        "pass --timeout-seconds or set advanced.resources.timeout_seconds"
    ),
    "OPENROUTER_TIMEOUT_SECONDS": (
        "pass --timeout-seconds or set advanced.resources.timeout_seconds"
    ),
    "REVIEWSENSEI_OPENROUTER_TIMEOUT_SECONDS": (
        "pass --timeout-seconds or set advanced.resources.timeout_seconds"
    ),
}


class ConfigurationError(ReviewInputError):
    """Raised when ReviewSensei configuration cannot be trusted."""

    def __init__(
        self,
        message: str,
        *,
        source: str | None = None,
        field: str | None = None,
        line: int | None = None,
        diagnostic: str | None = None,
    ) -> None:
        self.source = source
        self.field = field
        self.line = line
        location = ""
        if source:
            location = source if line is None else f"{source}:{line}"
        prefix = f"{location}: " if location else ""
        path = f"{field}: " if field else ""
        super().__init__(f"{prefix}{path}{message}", diagnostic=diagnostic)


@dataclass(frozen=True)
class BackendDefaults:
    """Documented packaged defaults for one canonical inference backend."""

    backend: str
    base_url: str
    credential_env: str | None
    credential_required: bool
    runner_kind: str
    timeout_seconds: float | None
    upstream_provider: str | None = None
    internal: bool = False


_OPENAI_CHAT_DEFAULTS = BackendDefaults(
    backend="openai",
    base_url=DEFAULT_OPENAI_BASE_URL,
    credential_env="OPENAI_API_KEY",
    credential_required=True,
    runner_kind="hosted",
    timeout_seconds=900.0,
)


BACKEND_DEFAULTS: Mapping[str, BackendDefaults] = {
    "local-ollama": BackendDefaults(
        backend="local-ollama",
        base_url=DEFAULT_LOCAL_BASE_URL,
        credential_env="OLLAMA_API_KEY",
        credential_required=False,
        runner_kind="local",
        timeout_seconds=900.0,
    ),
    "cloud-ollama": BackendDefaults(
        backend="cloud-ollama",
        base_url=DEFAULT_CLOUD_BASE_URL,
        credential_env="OLLAMA_API_KEY",
        credential_required=True,
        runner_kind="hosted",
        timeout_seconds=900.0,
    ),
    "ollama-cli": BackendDefaults(
        backend="ollama-cli",
        base_url="",
        credential_env=None,
        credential_required=False,
        runner_kind="local",
        timeout_seconds=900.0,
    ),
    "openrouter": BackendDefaults(
        backend="openrouter",
        base_url=DEFAULT_OPENROUTER_BASE_URL,
        credential_env="OPENROUTER_API_KEY",
        credential_required=True,
        runner_kind="hosted",
        timeout_seconds=120.0,
        upstream_provider=DEFAULT_OPENROUTER_UPSTREAM,
    ),
    "openai": _OPENAI_CHAT_DEFAULTS,
    "openai-compatible": replace(_OPENAI_CHAT_DEFAULTS, backend="openai-compatible"),
    "gemini": BackendDefaults(
        backend="gemini",
        base_url=GEMINI_BASE_URL,
        credential_env="GEMINI_API_KEY",
        credential_required=True,
        runner_kind="hosted",
        timeout_seconds=120.0,
    ),
    **{
        name: BackendDefaults(
            backend=name,
            base_url=native_cli_endpoint(name),
            credential_env=None,
            credential_required=False,
            runner_kind="local",
            timeout_seconds=120.0,
        )
        for name in sorted(NATIVE_CLI_BACKENDS)
    },
    "fixture": BackendDefaults(
        backend="fixture",
        base_url="",
        credential_env=None,
        credential_required=False,
        runner_kind="local",
        timeout_seconds=None,
        internal=True,
    ),
}


def documented_backend_names() -> tuple[str, ...]:
    """Return the canonical backend names supported by a configuration file."""

    return tuple(
        name for name, defaults in BACKEND_DEFAULTS.items() if not defaults.internal
    )


def internal_backend_names() -> tuple[str, ...]:
    """Return the canonical backend names reserved for repository test seams."""

    return tuple(
        name for name, defaults in BACKEND_DEFAULTS.items() if defaults.internal
    )


def backend_defaults(backend: str) -> BackendDefaults:
    """Return the documented packaged defaults for ``backend``."""

    defaults = BACKEND_DEFAULTS.get(backend)
    if defaults is None:
        raise ConfigurationError(
            f"backend '{_bounded_echo(backend)}' is not supported; supported "
            f"backends are {', '.join(documented_backend_names())}"
        )
    return defaults


@dataclass(frozen=True)
class InferenceSection:
    backend: str | None = None
    model: str | None = None


@dataclass(frozen=True)
class GitHubSection:
    automatic_reviews: bool = True
    writes: bool = False
    reviews: str = "auto-approve"
    mentions: bool = True
    learning: str = "disabled"
    artifacts: str = "none"
    operation_entry: str = "enabled"
    publication_inventory: str = "legacy"


@dataclass(frozen=True)
class EndpointSection:
    base_url: str | None = None
    allow_custom_endpoint: bool = False
    credential_env: str | None = None


@dataclass(frozen=True)
class RoutingSection:
    upstream_provider: str | None = None


@dataclass(frozen=True)
class SymbolContextSection:
    enabled: bool = False
    allowed_paths: tuple[str, ...] = ()
    max_files: int = SYMBOL_CONTEXT_MAX_FILES_CEILING
    max_bytes: int = SYMBOL_CONTEXT_MAX_BYTES_CEILING
    max_depth: int = SYMBOL_CONTEXT_MAX_DEPTH_CEILING


@dataclass(frozen=True)
class SupplementalDocumentsSection:
    version_only_action_updates: bool = True
    guidance_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class ContextSection:
    symbol_context: SymbolContextSection = field(default_factory=SymbolContextSection)
    supplemental_documents: SupplementalDocumentsSection = field(
        default_factory=SupplementalDocumentsSection
    )
    targeted_diff_evidence: bool = True


@dataclass(frozen=True)
class EgressSection:
    allow_data_egress: bool = False


@dataclass(frozen=True)
class LargeChangeSection:
    orchestrate: bool = False


@dataclass(frozen=True)
class ResourceSection:
    timeout_seconds: float | None = None
    max_provider_calls: int | None = None
    review_deadline_seconds: int | None = None
    # Only hosted plans with separate primary-call accounting may use this.
    provider_call_reserve: int = 0
    stage_limits: StageLimits = field(default_factory=StageLimits)


@dataclass(frozen=True)
class GeneratedMirrorRule:
    name: str
    canonical_sources: tuple[str, ...]
    mirror_paths: tuple[str, ...]
    generator_sources: tuple[str, ...]
    generator_command: tuple[str, ...]
    timeout_seconds: int = GENERATED_MIRROR_DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        def _fail(field_path: str, message: str) -> ConfigurationError:
            return ConfigurationError(f"{field_path} {message}", field=field_path)

        (
            _,
            norm_canonical,
            norm_mirror,
            norm_generator,
            norm_command,
            norm_timeout,
        ) = _validate_generated_mirror_rule_fields(
            name=self.name,
            canonical_sources=self.canonical_sources,
            mirror_paths=self.mirror_paths,
            generator_sources=self.generator_sources,
            generator_command=self.generator_command,
            timeout_seconds=self.timeout_seconds,
            field_prefix=f"advanced.generated_mirrors.{self.name}",
            fail=_fail,
        )
        object.__setattr__(self, "canonical_sources", norm_canonical)
        object.__setattr__(self, "mirror_paths", norm_mirror)
        object.__setattr__(self, "generator_sources", norm_generator)
        object.__setattr__(self, "generator_command", norm_command)
        object.__setattr__(self, "timeout_seconds", norm_timeout)


@dataclass(frozen=True)
class AdvancedSection:
    endpoint: EndpointSection = field(default_factory=EndpointSection)
    routing: RoutingSection = field(default_factory=RoutingSection)
    context: ContextSection = field(default_factory=ContextSection)
    egress: EgressSection = field(default_factory=EgressSection)
    large_changes: LargeChangeSection = field(default_factory=LargeChangeSection)
    resources: ResourceSection = field(default_factory=ResourceSection)
    review_work: ReviewWorkBudgets = field(default_factory=ReviewWorkBudgets)
    generated_mirrors: tuple[GeneratedMirrorRule, ...] = ()

    def apply_review_budget(self, budget: ResourceBudget) -> ResourceBudget:
        """Apply the unified call cap and whole-review deadline to a budget."""
        resources = self.resources
        if (
            self.review_work.mode == "unified"
            and resources.max_provider_calls is not None
        ):
            budget = replace(budget, max_provider_calls=resources.max_provider_calls)
        if resources.review_deadline_seconds is not None:
            budget = replace(
                budget, timeout_ms=resources.review_deadline_seconds * 1000
            )
        return budget


@dataclass(frozen=True)
class WorkspaceSection:
    root: str | None = None


@dataclass(frozen=True)
class ReviewSection:
    quality: str = "current"


@dataclass(frozen=True)
class ProductConfiguration:
    """A validated configuration document plus its provenance."""

    schema: int
    inference: InferenceSection
    github: GitHubSection
    advanced: AdvancedSection
    source: str | None
    root: Path
    declared: Mapping[str, int]
    api_request_limit: int = DEFAULT_API_REQUEST_LIMIT
    review: ReviewSection = field(default_factory=ReviewSection)
    decision: DecisionConfiguration = field(default_factory=DecisionConfiguration)
    autofix: AutofixConfiguration = field(default_factory=AutofixConfiguration)
    workspace: WorkspaceSection = field(default_factory=WorkspaceSection)
    shared_routes: SharedRoutes | None = None

    @property
    def review_backend_path(self) -> str:
        line = self.line_of("inference.backend")
        if line is not None:
            for path in ("routing.review.profile", "routing.default_profile"):
                if self.line_of(path) == line:
                    return path
        return "inference.backend"

    @property
    def review_model_path(self) -> str:
        if self.is_declared("routing.review.model"):
            return "routing.review.model"
        return "inference.model"

    @property
    def review_routing_selected(self) -> bool:
        """A Decision-only route leaves explicit legacy Review settings intact."""
        return self.review_backend_path != "inference.backend" or self.is_declared(
            "routing.review.model"
        )

    def validate_role_credentials(self, endpoint: str, key: str | None) -> None:
        """Check the effective Review selection against the configured roles."""
        if self.is_declared("routing"):
            validate_core_role_credentials(
                endpoint,
                key,
                self.decision.endpoint if self.decision.enabled else None,
                self.decision.api_key_env if self.decision.enabled else None,
                routed_review=self.review_routing_selected,
            )

    def is_declared(self, field_path: str) -> bool:
        return field_path in self.declared

    def line_of(self, field_path: str) -> int | None:
        """Locate a value without treating a profile default as an explicit field."""
        if field_path in self.declared:
            return self.declared[field_path]
        if self.decision.enabled and self.is_declared("routing"):
            if (field_path == "decision.model" and self.decision.model is not None) or (
                field_path == "decision.api_key_env"
                and self.decision.api_key_env is not None
            ):
                return self.declared.get("decision.provider")
        return None


def default_configuration(*, root: Path | None = None) -> ProductConfiguration:
    """Return the configuration used when no file is selected or present."""

    return ProductConfiguration(
        schema=SUPPORTED_SCHEMA_VERSION,
        inference=InferenceSection(),
        github=GitHubSection(),
        advanced=AdvancedSection(),
        source=None,
        root=root if root is not None else Path.cwd(),
        declared={},
    )


def _project_config_root(directory: Path) -> Path:
    """Find an enclosing Git root, or use the explicitly selected directory."""
    directory = directory.resolve()
    for candidate in (directory, *directory.parents):
        marker = candidate / ".git"
        if marker.is_dir() or marker.is_file():
            return candidate
    return directory


def load_configuration(
    path: Path | None = None, *, include_shared_routing: bool = False
) -> ProductConfiguration:
    """Load native policy and, if requested, sibling repository routing."""
    root = _project_config_root(Path.cwd()) if include_shared_routing else Path.cwd()
    if path is None:
        candidate = (
            root / DEFAULT_CONFIG_FILENAME
            if root != Path.cwd()
            else Path(DEFAULT_CONFIG_FILENAME)
        )
        path = candidate if candidate.exists() or candidate.is_symlink() else None
    elif not path.exists() and not path.is_symlink():
        raise ConfigurationError(f"configuration file not found: {path}")
    if path is None:
        configuration = default_configuration(root=root)
    else:
        if path.is_symlink():
            raise ConfigurationError(
                f"configuration file must not be a symbolic link: {path}"
            )
        text = read_bounded_utf8(path, maximum=MAX_CONFIG_BYTES, label="configuration")
        configuration = parse_configuration_text(
            text, source=str(path), root=path.resolve().parent
        )
    if not include_shared_routing:
        return configuration
    shared = _project_config_root(configuration.root) / SHARED_ROUTING_FILENAME
    if shared.is_symlink():
        raise ConfigurationError("shared routing file must not be a symbolic link")
    if not shared.exists():
        return configuration
    raw = read_bounded_utf8(
        shared, maximum=MAX_CONFIG_BYTES, label="shared routing configuration"
    )
    return with_shared_routing(configuration, raw)


def with_shared_routing(
    configuration: ProductConfiguration, text: str
) -> ProductConfiguration:
    """Attach explicitly supplied checked-in route data, not native policy."""
    values, _ = _parse_document(
        text, source=SHARED_ROUTING_FILENAME, shared_routing=True
    )
    try:
        routes = parse_shared_routes(values)
    except LLMRouteError as exc:
        raise ConfigurationError(
            str(exc), source=SHARED_ROUTING_FILENAME, diagnostic=exc.diagnostic
        ) from exc
    return replace(configuration, shared_routes=routes)


def parse_configuration_text(
    text: object,
    *,
    source: str = DEFAULT_CONFIG_FILENAME,
    root: Path | None = None,
) -> ProductConfiguration:
    """Parse and validate one configuration document."""

    raw_values, raw_lines = _parse_document(text, source=source)
    values, lines = expand_role_routing(raw_values, raw_lines, source=source)
    return _build_configuration(
        values,
        lines,
        source=source,
        root=root if root is not None else Path.cwd(),
    )


def _parse_document(
    text: object, *, source: str, shared_routing: bool = False
) -> tuple[dict[str, Any], dict[str, int]]:
    if not isinstance(text, str):
        raise ConfigurationError("configuration text must be a string", source=source)
    try:
        size = len(text.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise ConfigurationError(
            "configuration must be valid UTF-8", source=source
        ) from exc
    if size > MAX_CONFIG_BYTES:
        raise ConfigurationError(
            f"configuration exceeds {MAX_CONFIG_BYTES} bytes", source=source
        )
    entries = _significant_entries(text, source=source)
    if not entries:
        raise ConfigurationError(
            "configuration is empty; add 'schema: 1'", source=source
        )
    if entries[0].indent != 0:
        raise ConfigurationError(
            "the document root must not be indented",
            source=source,
            line=entries[0].number,
        )
    lines: dict[str, int] = {}
    values, position = _parse_block(
        entries,
        0,
        0,
        (),
        lines,
        source=source,
        depth=1,
        shared_routing=shared_routing,
    )
    if position != len(entries):
        raise ConfigurationError(
            "unexpected indentation",
            source=source,
            line=entries[position].number,
        )
    return values, lines


@dataclass(frozen=True)
class _Entry:
    number: int
    indent: int
    content: str


def _significant_entries(text: str, *, source: str) -> list[_Entry]:
    raw_lines = text.splitlines()
    if len(raw_lines) > MAX_CONFIG_LINES:
        raise ConfigurationError(
            f"configuration exceeds {MAX_CONFIG_LINES} lines", source=source
        )
    entries: list[_Entry] = []
    document_start_seen = False
    for number, raw in enumerate(raw_lines, start=1):
        line = raw.rstrip()
        prefix = line[: len(line) - len(line.lstrip(" \t"))]
        if "\t" in prefix:
            raise ConfigurationError(
                "indentation must use spaces; tabs are not supported",
                source=source,
                line=number,
            )
        content = _strip_comment(line[len(prefix) :]).rstrip()
        if not content:
            continue
        if content in {"---", "..."}:
            if content == "---" and not entries and not document_start_seen:
                document_start_seen = True
                continue
            raise ConfigurationError(
                "multiple YAML documents are not supported",
                source=source,
                line=number,
            )
        entries.append(_Entry(number, len(prefix), content))
    return entries


def _strip_comment(text: str) -> str:
    quote: str | None = None
    index = 0
    while index < len(text):
        character = text[index]
        if quote is not None:
            if quote == "'" and character == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                quote = None
            elif quote == '"' and character == "\\":
                index += 2
                continue
            elif quote == '"' and character == '"':
                quote = None
        elif character in {"'", '"'}:
            quote = character
        elif character == "#" and (index == 0 or text[index - 1] in " \t"):
            return text[:index]
        index += 1
    return text


def _parse_block(
    entries: list[_Entry],
    position: int,
    indent: int,
    path: tuple[str, ...],
    lines: dict[str, int],
    *,
    source: str,
    depth: int,
    shared_routing: bool = False,
) -> tuple[Any, int]:
    if depth > MAX_CONFIG_DEPTH:
        raise ConfigurationError(
            "configuration nesting is too deep",
            source=source,
            line=entries[position].number,
        )
    if _is_sequence_entry(entries[position].content):
        return _parse_sequence(entries, position, indent, path, lines, source=source)
    return _parse_mapping(
        entries,
        position,
        indent,
        path,
        lines,
        source=source,
        depth=depth,
        shared_routing=shared_routing,
    )


def _parse_sequence(
    entries: list[_Entry],
    position: int,
    indent: int,
    path: tuple[str, ...],
    lines: dict[str, int],
    *,
    source: str,
) -> tuple[list[Any], int]:
    items: list[Any] = []
    while position < len(entries):
        entry = entries[position]
        if entry.indent < indent:
            break
        if entry.indent > indent:
            raise ConfigurationError(
                "unexpected indentation", source=source, line=entry.number
            )
        if not _is_sequence_entry(entry.content):
            raise ConfigurationError(
                "a sequence cannot contain a 'key: value' entry",
                source=source,
                line=entry.number,
            )
        item = entry.content[1:].strip()
        if not item:
            raise ConfigurationError(
                "empty sequence items are not supported",
                source=source,
                line=entry.number,
            )
        if _split_mapping_entry(item) is not None:
            raise ConfigurationError(
                "sequence items must be scalars; nested mappings are not supported",
                source=source,
                line=entry.number,
            )
        if len(items) >= MAX_SEQUENCE_ITEMS:
            raise ConfigurationError(
                f"sequences are limited to {MAX_SEQUENCE_ITEMS} items",
                source=source,
                line=entry.number,
            )
        items.append(_parse_scalar(item, source=source, line=entry.number))
        lines[_render_path(path + (str(len(items) - 1),))] = entry.number
        position += 1
    return items, position


def _parse_mapping(
    entries: list[_Entry],
    position: int,
    indent: int,
    path: tuple[str, ...],
    lines: dict[str, int],
    *,
    source: str,
    depth: int,
    shared_routing: bool = False,
) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    while position < len(entries):
        entry = entries[position]
        if entry.indent < indent:
            break
        if entry.indent > indent:
            raise ConfigurationError(
                "unexpected indentation", source=source, line=entry.number
            )
        split = _split_mapping_entry(entry.content)
        if split is None:
            raise ConfigurationError(
                "expected a 'key: value' entry", source=source, line=entry.number
            )
        key, value_text = split
        shared_scoped_key = shared_routing and (
            (
                len(path) == 4
                and path[:2] == ("llm", "tools")
                and path[-1] == "stages"
                and STAGE_ID.fullmatch(key) is not None
            )
            or (
                path[:1] == ("llm",)
                and path[-1:] == ("provider_options",)
                and OPTION_ID.fullmatch(key) is not None
            )
        )
        if not shared_scoped_key:
            _validate_key(key, source=source, line=entry.number)
        field_path = _render_path(path + (key,))
        if key in mapping:
            raise ConfigurationError(
                f"duplicate field '{key}'",
                source=source,
                field=field_path,
                line=entry.number,
            )
        if value_text:
            value: Any = _parse_scalar(value_text, source=source, line=entry.number)
            position += 1
        else:
            child_position = position + 1
            if (
                child_position < len(entries)
                and entries[child_position].indent > indent
            ):
                value, position = _parse_block(
                    entries,
                    child_position,
                    entries[child_position].indent,
                    path + (key,),
                    lines,
                    source=source,
                    depth=depth + 1,
                    shared_routing=shared_routing,
                )
            else:
                value = None
                position = child_position
        # a key without a usable value is reported like an omitted field, so
        # `config show --explain` attributes the effective value to its default
        if value is not None:
            lines[field_path] = entry.number
        mapping[key] = value
    return mapping, position


def _is_sequence_entry(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def _split_mapping_entry(content: str) -> tuple[str, str] | None:
    quote: str | None = None
    index = 0
    while index < len(content):
        character = content[index]
        if quote is not None:
            if quote == "'" and character == "'":
                if index + 1 < len(content) and content[index + 1] == "'":
                    index += 2
                    continue
                quote = None
            elif quote == '"' and character == "\\":
                index += 2
                continue
            elif quote == '"' and character == '"':
                quote = None
        elif character in {"'", '"'}:
            quote = character
        elif character == ":" and (
            index + 1 == len(content) or content[index + 1] in " \t"
        ):
            return content[:index].strip(), content[index + 1 :].strip()
        index += 1
    return None


def _validate_key(key: str, *, source: str, line: int) -> None:
    if not key:
        raise ConfigurationError(
            "an empty field name is not allowed", source=source, line=line
        )
    if key[0] in {"'", '"'}:
        raise ConfigurationError(
            "quoted field names are not supported", source=source, line=line
        )
    if len(key.encode("utf-8", errors="strict")) > MAX_KEY_BYTES:
        raise ConfigurationError(
            "field name exceeds the supported size", source=source, line=line
        )
    if not _KEY_PATTERN.fullmatch(key):
        raise ConfigurationError(
            f"field name '{_bounded_echo(key)}' is not supported; use lower-case "
            "letters, digits, and underscores",
            source=source,
            line=line,
        )


def _parse_scalar(text: str, *, source: str, line: int) -> Any:
    if len(text.encode("utf-8", errors="strict")) > MAX_SCALAR_BYTES:
        raise ConfigurationError(
            "value exceeds the supported size", source=source, line=line
        )
    if text[0] in {"&", "*", "!", "{", "[", "|", ">", "@", "`"}:
        raise ConfigurationError(
            _unsupported_construct_message(text[0]), source=source, line=line
        )
    if text[0] in {"'", '"'}:
        value = _parse_quoted_scalar(text, source=source, line=line)
    elif text.startswith("- "):
        raise ConfigurationError(
            "a mapping value cannot be a sequence on the same line; use '- item' "
            "entries on the following lines",
            source=source,
            line=line,
        )
    else:
        value = _plain_scalar(text)
    _reject_control_characters(value, source=source, line=line)
    return value


def _unsupported_construct_message(character: str) -> str:
    if character == "&":
        return "YAML anchors are not supported"
    if character == "*":
        return "YAML aliases are not supported"
    if character == "!":
        return "YAML tags are not supported"
    if character in {"{", "["}:
        return (
            "flow collections are not supported; use block mappings and '- ' sequences"
        )
    if character in {"|", ">"}:
        return "block scalars are not supported; use a single-line quoted value"
    return "this value syntax is not supported"


def _parse_quoted_scalar(text: str, *, source: str, line: int) -> str:
    quote = text[0]
    if len(text) < 2 or not text.endswith(quote):
        raise ConfigurationError("unterminated quoted value", source=source, line=line)
    body = text[1:-1]
    if quote == "'":
        return _decode_single_quoted(body, source=source, line=line)
    return _decode_double_quoted(body, source=source, line=line)


def _decode_single_quoted(body: str, *, source: str, line: int) -> str:
    result: list[str] = []
    index = 0
    while index < len(body):
        character = body[index]
        if character != "'":
            result.append(character)
            index += 1
            continue
        if index + 1 < len(body) and body[index + 1] == "'":
            result.append("'")
            index += 2
            continue
        raise ConfigurationError(
            "single quotes inside a single-quoted value must be doubled",
            source=source,
            line=line,
        )
    return "".join(result)


_QUOTE_ESCAPES = {
    "\\": "\\",
    '"': '"',
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "/": "/",
}


def _decode_double_quoted(body: str, *, source: str, line: int) -> str:
    result: list[str] = []
    index = 0
    while index < len(body):
        character = body[index]
        if character != "\\":
            result.append(character)
            index += 1
            continue
        if index + 1 >= len(body):
            raise ConfigurationError(
                "unterminated escape sequence", source=source, line=line
            )
        escape = body[index + 1]
        if escape in _QUOTE_ESCAPES:
            result.append(_QUOTE_ESCAPES[escape])
            index += 2
            continue
        if escape == "u" and index + 6 <= len(body):
            digits = body[index + 2 : index + 6]
            try:
                result.append(chr(int(digits, 16)))
            except ValueError as exc:
                raise ConfigurationError(
                    "invalid \\u escape sequence", source=source, line=line
                ) from exc
            index += 6
            continue
        raise ConfigurationError(
            f"escape sequence '\\{escape}' is not supported",
            source=source,
            line=line,
        )
    return "".join(result)


def _plain_scalar(text: str) -> Any:
    if text in {"null", "Null", "NULL", "~"}:
        return None
    if text in {"true", "True", "TRUE"}:
        return True
    if text in {"false", "False", "FALSE"}:
        return False
    if _INTEGER_PATTERN.fullmatch(text):
        return int(text)
    if _FLOAT_PATTERN.fullmatch(text):
        return float(text)
    return text


def _reject_control_characters(value: Any, *, source: str, line: int) -> None:
    if not isinstance(value, str):
        return
    for character in value:
        if character in {"\n", "\t", "\r"}:
            continue
        if ord(character) < 0x20 or ord(character) == 0x7F:
            raise ConfigurationError(
                "value contains unsupported control characters",
                source=source,
                line=line,
            )


def _render_path(path: tuple[str, ...]) -> str:
    return ".".join(path)


def _build_configuration(
    values: Mapping[str, Any],
    lines: Mapping[str, int],
    *,
    source: str,
    root: Path,
) -> ProductConfiguration:
    def fail(field_path: str, message: str) -> ConfigurationError:
        return ConfigurationError(
            message,
            source=source,
            field=field_path,
            line=lines.get(field_path),
        )

    _reject_unknown_fields(values, (), lines, source=source)
    if "schema" not in values:
        raise fail("schema", "'schema: 1' is required")
    schema = values["schema"]
    if isinstance(schema, bool) or not isinstance(schema, int):
        raise fail("schema", "schema must be the integer version '1'")
    if schema != SUPPORTED_SCHEMA_VERSION:
        raise fail(
            "schema",
            f"schema {schema} is not supported; this build supports schema "
            f"{SUPPORTED_SCHEMA_VERSION}",
        )
    inference = _build_inference(
        values.get("inference"), lines, source=source, fail=fail
    )
    github = _build_github(values.get("github"), lines, source=source, fail=fail)
    review = _build_review(values.get("review"), lines, source=source, fail=fail)
    workspace = _build_workspace(
        values.get("workspace"), lines, source=source, fail=fail
    )
    advanced = _build_advanced(values.get("advanced"), lines, source=source, fail=fail)
    api_request_limit = values.get("api_request_limit", DEFAULT_API_REQUEST_LIMIT)
    if (
        type(api_request_limit) is not int
        or not 1 <= api_request_limit <= MAX_API_REQUEST_LIMIT
    ):
        raise fail(
            "api_request_limit",
            f"must be an integer from 1 to {MAX_API_REQUEST_LIMIT}; admission also requires the measured startup envelope",
        )
    return ProductConfiguration(
        schema=schema,
        inference=inference,
        github=github,
        advanced=advanced,
        source=source,
        root=root,
        declared=dict(lines),
        api_request_limit=api_request_limit,
        review=review,
        workspace=workspace,
        autofix=autofix_configuration(values, lines, source=source),
        decision=DecisionConfiguration.from_dict(
            values.get("decision"),
            review_budget=advanced.apply_review_budget(ResourceBudget()),
        ),
    )


def _reject_unknown_fields(
    values: Mapping[str, Any],
    path: tuple[str, ...],
    lines: Mapping[str, int],
    *,
    source: str,
    supported: Sequence[str] = ROOT_FIELDS,
) -> None:
    for key in values:
        if key in supported:
            continue
        field_path = _render_path(path + (key,))
        retired = RETIRED_FIELDS.get(field_path) or RETIRED_FIELDS.get(key)
        if retired is not None:
            message = (
                f"'{key}' was retired; use {retired}"
                if _RETIRED_REPLACEMENT_PATTERN.fullmatch(retired)
                else f"'{key}' was retired: {retired}"
            )
        else:
            message = (
                f"field '{key}' is not supported; supported fields are "
                f"{', '.join(supported)}"
            )
        raise ConfigurationError(
            message,
            source=source,
            field=field_path,
            line=lines.get(field_path),
        )


def _mapping_field(
    value: Any,
    field_path: str,
    *,
    source: str,
    fail: Any,
) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise fail(field_path, "must be a mapping of fields")
    return value


def _bool_field(value: Any, field_path: str, default: bool, *, fail: Any) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        raise fail(
            field_path,
            f"must be true or false, not the string '{_bounded_echo(value)}'",
        )
    raise fail(field_path, "must be true or false")


def _string_field(
    value: Any, field_path: str, default: str | None, *, fail: Any
) -> str | None:
    if value is None:
        return default
    if not isinstance(value, str):
        raise fail(field_path, "must be a string")
    if not value.strip():
        raise fail(field_path, "must not be empty")
    if len(value.encode("utf-8", errors="strict")) > MAX_SCALAR_BYTES:
        raise fail(field_path, "exceeds the supported size")
    return value


def _positive_int_field(
    value: Any,
    field_path: str,
    default: int,
    *,
    ceiling: int,
    fail: Any,
) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise fail(field_path, "must be an integer")
    if value < 1:
        raise fail(field_path, "must be a positive integer")
    if value > ceiling:
        raise fail(
            field_path,
            f"must not exceed the packaged ceiling {ceiling}; hard safety "
            "ceilings are not configurable",
        )
    return value


def _enum_field(
    value: Any,
    field_path: str,
    allowed: Sequence[str],
    default: str,
    *,
    fail: Any,
) -> str:
    if value is None:
        return default
    if not isinstance(value, str):
        raise fail(field_path, f"must be one of {', '.join(allowed)}")
    if value not in allowed:
        raise fail(
            field_path,
            f"'{_bounded_echo(value)}' is not supported; use one of "
            f"{', '.join(allowed)}",
        )
    return value


def _build_workspace(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> WorkspaceSection:
    mapping = _mapping_field(value, "workspace", source=source, fail=fail)
    _reject_unknown_fields(
        mapping, ("workspace",), lines, source=source, supported=WORKSPACE_FIELDS
    )
    root_val = _string_field(mapping.get("root"), "workspace.root", None, fail=fail)
    if root_val is not None and ("\x00" in root_val or not root_val.strip()):
        raise fail("workspace.root", "must be a non-empty path without NUL bytes")
    return WorkspaceSection(root=root_val)


def _build_review(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> ReviewSection:
    mapping = _mapping_field(value, "review", source=source, fail=fail)
    _reject_unknown_fields(
        mapping, ("review",), lines, source=source, supported=REVIEW_FIELDS
    )
    return ReviewSection(
        quality=_enum_field(
            mapping.get("quality"),
            "review.quality",
            REVIEW_QUALITIES,
            "current",
            fail=fail,
        )
    )


def _build_inference(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> InferenceSection:
    mapping = _mapping_field(value, "inference", source=source, fail=fail)
    _reject_unknown_fields(
        mapping, ("inference",), lines, source=source, supported=INFERENCE_FIELDS
    )
    backend = _string_field(
        mapping.get("backend"), "inference.backend", None, fail=fail
    )
    model = _string_field(mapping.get("model"), "inference.model", None, fail=fail)
    if backend is not None and backend not in documented_backend_names():
        raise ConfigurationError(
            f"llm_route_incompatible: '{_bounded_echo(backend)}' is not a canonical backend; use one of "
            f"{', '.join(documented_backend_names())}",
            source=source,
            field="inference.backend",
            line=lines.get("inference.backend"),
            diagnostic="llm_route_incompatible",
        )
    return InferenceSection(
        backend=backend,
        model=model,
    )


def _build_github(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> GitHubSection:
    mapping = _mapping_field(value, "github", source=source, fail=fail)
    _reject_unknown_fields(
        mapping, ("github",), lines, source=source, supported=GITHUB_FIELDS
    )
    return GitHubSection(
        automatic_reviews=_bool_field(
            mapping.get("automatic_reviews"),
            "github.automatic_reviews",
            True,
            fail=fail,
        ),
        writes=_bool_field(mapping.get("writes"), "github.writes", False, fail=fail),
        reviews=_enum_field(
            mapping.get("reviews"),
            "github.reviews",
            REVIEW_POLICIES,
            "auto-approve",
            fail=fail,
        ),
        mentions=_bool_field(
            mapping.get("mentions"), "github.mentions", True, fail=fail
        ),
        learning=_enum_field(
            mapping.get("learning"),
            "github.learning",
            LEARNING_MODES,
            "disabled",
            fail=fail,
        ),
        artifacts=_enum_field(
            mapping.get("artifacts"),
            "github.artifacts",
            ARTIFACT_MODES,
            "none",
            fail=fail,
        ),
        publication_inventory=_enum_field(
            mapping.get("publication_inventory"),
            "github.publication_inventory",
            PUBLICATION_INVENTORIES,
            "legacy",
            fail=fail,
        ),
        operation_entry=_enum_field(
            mapping.get("operation_entry"),
            "github.operation_entry",
            OPERATION_ENTRY_MODES,
            "enabled",
            fail=fail,
        ),
    )


def _build_advanced(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> AdvancedSection:
    mapping = _mapping_field(value, "advanced", source=source, fail=fail)
    _reject_unknown_fields(
        mapping, ("advanced",), lines, source=source, supported=ADVANCED_FIELDS
    )
    return AdvancedSection(
        endpoint=_build_endpoint(
            mapping.get("endpoint"), lines, source=source, fail=fail
        ),
        routing=_build_routing(mapping.get("routing"), lines, source=source, fail=fail),
        context=_build_context(mapping.get("context"), lines, source=source, fail=fail),
        egress=_build_egress(mapping.get("egress"), lines, source=source, fail=fail),
        large_changes=_build_large_changes(
            mapping.get("large_changes"), lines, source=source, fail=fail
        ),
        resources=_build_resources(
            mapping.get("resources"), lines, source=source, fail=fail
        ),
        review_work=_build_review_work(
            mapping.get("review_work"), lines, source=source, fail=fail
        ),
        generated_mirrors=_build_generated_mirrors(
            mapping.get("generated_mirrors"), lines, source=source, fail=fail
        ),
    )


def _build_endpoint(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> EndpointSection:
    mapping = _mapping_field(value, "advanced.endpoint", source=source, fail=fail)
    _reject_unknown_fields(
        mapping,
        ("advanced", "endpoint"),
        lines,
        source=source,
        supported=ENDPOINT_FIELDS,
    )
    base_url = _string_field(
        mapping.get("base_url"), "advanced.endpoint.base_url", None, fail=fail
    )
    credential_env = _string_field(
        mapping.get("credential_env"),
        "advanced.endpoint.credential_env",
        None,
        fail=fail,
    )
    if credential_env is not None and not _CREDENTIAL_ENV_PATTERN.fullmatch(
        credential_env
    ):
        raise fail(
            "advanced.endpoint.credential_env",
            "must be an environment variable name such as OPENAI_API_KEY",
        )
    return EndpointSection(
        base_url=base_url,
        allow_custom_endpoint=_bool_field(
            mapping.get("allow_custom_endpoint"),
            "advanced.endpoint.allow_custom_endpoint",
            False,
            fail=fail,
        ),
        credential_env=credential_env,
    )


def _build_routing(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> RoutingSection:
    mapping = _mapping_field(value, "advanced.routing", source=source, fail=fail)
    _reject_unknown_fields(
        mapping, ("advanced", "routing"), lines, source=source, supported=ROUTING_FIELDS
    )
    upstream = _string_field(
        mapping.get("upstream_provider"),
        "advanced.routing.upstream_provider",
        None,
        fail=fail,
    )
    if upstream is not None:
        try:
            OpenRouterRoutingPolicy(upstream_provider=upstream)
        except ValueError as exc:
            raise fail("advanced.routing.upstream_provider", str(exc)) from exc
    return RoutingSection(upstream_provider=upstream)


def _build_context(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> ContextSection:
    mapping = _mapping_field(value, "advanced.context", source=source, fail=fail)
    _reject_unknown_fields(
        mapping, ("advanced", "context"), lines, source=source, supported=CONTEXT_FIELDS
    )
    symbol_mapping = _mapping_field(
        mapping.get("symbol_context"),
        "advanced.context.symbol_context",
        source=source,
        fail=fail,
    )
    _reject_unknown_fields(
        symbol_mapping,
        ("advanced", "context", "symbol_context"),
        lines,
        source=source,
        supported=SYMBOL_CONTEXT_FIELDS,
    )
    allowed_paths_value = symbol_mapping.get("allowed_paths")
    allowed_paths: tuple[str, ...] = ()
    if allowed_paths_value is not None:
        if not isinstance(allowed_paths_value, list):
            raise fail(
                "advanced.context.symbol_context.allowed_paths",
                "must be a sequence of repository-relative paths",
            )
        allowed_paths = tuple(
            _validate_allowed_path(
                item,
                fail=fail,
                field_path="advanced.context.symbol_context.allowed_paths",
            )
            for item in allowed_paths_value
        )
    supplemental_mapping = _mapping_field(
        mapping.get("supplemental_documents"),
        "advanced.context.supplemental_documents",
        source=source,
        fail=fail,
    )
    _reject_unknown_fields(
        supplemental_mapping,
        ("advanced", "context", "supplemental_documents"),
        lines,
        source=source,
        supported=SUPPLEMENTAL_DOCUMENTS_FIELDS,
    )
    guidance_paths_value = supplemental_mapping.get("guidance_paths")
    guidance_paths: tuple[str, ...] = ()
    if guidance_paths_value is not None:
        if not isinstance(guidance_paths_value, list):
            raise fail(
                "advanced.context.supplemental_documents.guidance_paths",
                "must be a sequence of repository-relative paths",
            )
        if len(guidance_paths_value) > SUPPLEMENTAL_GUIDANCE_PATHS_CEILING:
            raise fail(
                "advanced.context.supplemental_documents.guidance_paths",
                f"exceeds the maximum of {SUPPLEMENTAL_GUIDANCE_PATHS_CEILING} guidance paths",
            )
        normalized_guidance = tuple(
            _validate_allowed_path(
                item,
                fail=fail,
                field_path="advanced.context.supplemental_documents.guidance_paths",
            ).replace("\\", "/")
            for item in guidance_paths_value
        )
        guidance_paths = tuple(dict.fromkeys(normalized_guidance))
    return ContextSection(
        targeted_diff_evidence=_bool_field(
            mapping.get("targeted_diff_evidence"),
            "advanced.context.targeted_diff_evidence",
            True,
            fail=fail,
        ),
        symbol_context=SymbolContextSection(
            enabled=_bool_field(
                symbol_mapping.get("enabled"),
                "advanced.context.symbol_context.enabled",
                False,
                fail=fail,
            ),
            allowed_paths=allowed_paths,
            max_files=_positive_int_field(
                symbol_mapping.get("max_files"),
                "advanced.context.symbol_context.max_files",
                SYMBOL_CONTEXT_MAX_FILES_CEILING,
                ceiling=SYMBOL_CONTEXT_MAX_FILES_CEILING,
                fail=fail,
            ),
            max_bytes=_positive_int_field(
                symbol_mapping.get("max_bytes"),
                "advanced.context.symbol_context.max_bytes",
                SYMBOL_CONTEXT_MAX_BYTES_CEILING,
                ceiling=SYMBOL_CONTEXT_MAX_BYTES_CEILING,
                fail=fail,
            ),
            max_depth=_positive_int_field(
                symbol_mapping.get("max_depth"),
                "advanced.context.symbol_context.max_depth",
                SYMBOL_CONTEXT_MAX_DEPTH_CEILING,
                ceiling=SYMBOL_CONTEXT_MAX_DEPTH_CEILING,
                fail=fail,
            ),
        ),
        supplemental_documents=SupplementalDocumentsSection(
            version_only_action_updates=_bool_field(
                supplemental_mapping.get("version_only_action_updates"),
                "advanced.context.supplemental_documents.version_only_action_updates",
                True,
                fail=fail,
            ),
            guidance_paths=guidance_paths,
        ),
    )


def _validate_allowed_path(item: Any, *, fail: Any, field_path: str) -> str:
    if not isinstance(item, str) or not item.strip():
        raise fail(field_path, "must contain non-empty repository-relative paths")
    if len(item.encode("utf-8", errors="strict")) > 256:
        raise fail(field_path, "path exceeds the supported size")
    if item.startswith("/") or item.startswith("\\"):
        raise fail(field_path, "paths must be repository-relative")
    normalized = item.replace("\\", "/")
    if ".." in normalized.split("/"):
        raise fail(field_path, "paths must not traverse outside the repository")
    return item


def _build_egress(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> EgressSection:
    mapping = _mapping_field(value, "advanced.egress", source=source, fail=fail)
    _reject_unknown_fields(
        mapping, ("advanced", "egress"), lines, source=source, supported=EGRESS_FIELDS
    )
    return EgressSection(
        allow_data_egress=_bool_field(
            mapping.get("allow_data_egress"),
            "advanced.egress.allow_data_egress",
            False,
            fail=fail,
        )
    )


def _build_large_changes(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> LargeChangeSection:
    mapping = _mapping_field(value, "advanced.large_changes", source=source, fail=fail)
    _reject_unknown_fields(
        mapping,
        ("advanced", "large_changes"),
        lines,
        source=source,
        supported=LARGE_CHANGE_FIELDS,
    )
    return LargeChangeSection(
        orchestrate=_bool_field(
            mapping.get("orchestrate"),
            "advanced.large_changes.orchestrate",
            False,
            fail=fail,
        )
    )


def _build_review_work(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> ReviewWorkBudgets:
    mapping = _mapping_field(value, "advanced.review_work", source=source, fail=fail)
    _reject_unknown_fields(
        mapping,
        ("advanced", "review_work"),
        lines,
        source=source,
        supported=REVIEW_WORK_FIELDS,
    )
    defaults = ReviewWorkBudgets()
    fields = {
        name: _positive_int_field(
            mapping.get(name),
            f"advanced.review_work.{name}",
            getattr(defaults, name),
            ceiling=ceiling,
            fail=fail,
        )
        for name, ceiling in (
            ("batch_diff_bytes", 1_048_576),
            ("batch_prompt_bytes", 4_194_304),
            ("max_total_output_bytes", MAX_TOTAL_OUTPUT_BYTES),
            ("assessment_planning_tokens", MAX_EXACT_INTEGER),
            ("assessment_framing_tokens", MAX_EXACT_INTEGER),
            ("assessment_tokens_per_finding", MAX_EXACT_INTEGER),
        )
    }
    return ReviewWorkBudgets(
        mode=_enum_field(
            mapping.get("mode"),
            "advanced.review_work.mode",
            ("legacy", "unified"),
            "legacy",
            fail=fail,
        ),
        **fields,
    )


def _build_resources(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> ResourceSection:
    mapping = _mapping_field(value, "advanced.resources", source=source, fail=fail)
    _reject_unknown_fields(
        mapping,
        ("advanced", "resources"),
        lines,
        source=source,
        supported=RESOURCE_FIELDS,
    )
    timeout_value = mapping.get("timeout_seconds")
    timeout_seconds: float | None = None
    if timeout_value is not None:
        if isinstance(timeout_value, bool) or not isinstance(
            timeout_value, (int, float)
        ):
            raise fail("advanced.resources.timeout_seconds", "must be a number")
        timeout_seconds = float(timeout_value)
        if timeout_seconds <= 0:
            raise fail(
                "advanced.resources.timeout_seconds", "must be a positive number"
            )
        if timeout_seconds > TIMEOUT_SECONDS_CEILING:
            raise fail(
                "advanced.resources.timeout_seconds",
                f"must not exceed the packaged ceiling {int(TIMEOUT_SECONDS_CEILING)}",
            )
    max_provider_calls: int | None = None
    if mapping.get("max_provider_calls") is not None:
        max_provider_calls = _positive_int_field(
            mapping.get("max_provider_calls"),
            "advanced.resources.max_provider_calls",
            DEFAULT_TOTAL_WORK_MAX_PROVIDER_CALLS,
            ceiling=TOTAL_WORK_MAX_PROVIDER_CALLS_CEILING,
            fail=fail,
        )
    reserve = mapping.get("provider_call_reserve")
    if reserve is None:
        reserve = 0
    if type(reserve) is not int or not 0 <= reserve <= MAX_PROVIDER_CALL_RESERVE:
        raise fail(
            "advanced.resources.provider_call_reserve",
            f"must be an integer from 0 to {MAX_PROVIDER_CALL_RESERVE}",
        )
    review_deadline_seconds: int | None = None
    if mapping.get("review_deadline_seconds") is not None:
        review_deadline_seconds = _positive_int_field(
            mapping.get("review_deadline_seconds"),
            "advanced.resources.review_deadline_seconds",
            DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS // 1000,
            ceiling=RESOURCE_BUDGET_TIMEOUT_MS_CEILING // 1000,
            fail=fail,
        )
    try:
        stage_limits = parse_limits(
            {
                key: value
                for key, value in mapping.items()
                if key != "timeout_seconds" or value is not None
            },
            source="advanced.resources",
        )
    except LLMRouteError as exc:
        raise fail("advanced.resources", str(exc)) from exc
    return ResourceSection(
        timeout_seconds=timeout_seconds,
        stage_limits=stage_limits,
        max_provider_calls=max_provider_calls,
        review_deadline_seconds=review_deadline_seconds,
        provider_call_reserve=reserve,
    )


_SHELL_EXECUTABLES = frozenset({"sh", "bash", "zsh", "cmd", "powershell", "pwsh"})
_SCRIPT_EXTENSIONS = frozenset(
    {
        ".py",
        ".sh",
        ".bash",
        ".zsh",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".rb",
        ".pl",
        ".ps1",
        ".bat",
        ".cmd",
    }
)


def _normalize_mirror_repo_path(
    item: Any, *, field_path: str, fail: Any, allow_leading_dot_slash: bool = False
) -> str:
    if not isinstance(item, str) or not item.strip():
        raise fail(field_path, "must contain non-empty repository-relative paths")
    if len(item.encode("utf-8", errors="strict")) > 256:
        raise fail(field_path, "path exceeds the supported size")
    if any(ord(char) < 32 or ord(char) == 127 for char in item):
        raise fail(field_path, "paths must not contain control characters")
    if (
        item.startswith("/")
        or item.startswith("\\")
        or (len(item) >= 2 and item[1] == ":")
    ):
        raise fail(field_path, "paths must be repository-relative")
    normalized = item.replace("\\", "/")
    if allow_leading_dot_slash:
        while normalized.startswith("./"):
            normalized = normalized[2:]
    normalized = normalized.rstrip("/")
    if not normalized:
        raise fail(field_path, "must contain non-empty repository-relative paths")
    parts = normalized.split("/")
    if any(part in {"", ".", "..", ".git"} for part in parts):
        raise fail(
            field_path,
            "paths must be canonical repository-relative paths without traversal or .git",
        )
    return normalized


def _mirror_paths_overlap(first: str, second: str) -> bool:
    return (
        first == second
        or first.startswith(second + "/")
        or second.startswith(first + "/")
    )


def _mirror_path_covered_by(path: str, allowed_roots: Sequence[str]) -> bool:
    return any(
        _mirror_paths_overlap(path, root)
        and (path == root or path.startswith(root + "/"))
        for root in allowed_roots
    )


def _validate_generated_mirror_path_list(
    value: Any, *, field_path: str, fail: Any
) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or not value:
        raise fail(
            field_path,
            f"must be a sequence of 1..{GENERATED_MIRROR_MAX_PATHS} repository-relative paths",
        )
    if len(value) > GENERATED_MIRROR_MAX_PATHS:
        raise fail(
            field_path,
            f"exceeds the maximum of {GENERATED_MIRROR_MAX_PATHS} paths",
        )
    normalized = tuple(
        _normalize_mirror_repo_path(item, field_path=field_path, fail=fail)
        for item in value
    )
    return tuple(dict.fromkeys(normalized))


def _is_shell_wrapper_command(tokens: Sequence[str]) -> bool:
    if not tokens:
        return False
    index = 0
    exe = Path(tokens[0].replace("\\", "/")).name.lower().removesuffix(".exe")
    if exe == "env":
        index = 1
        while index < len(tokens) and (
            tokens[index].startswith("-") or "=" in tokens[index]
        ):
            index += 1
        if index >= len(tokens):
            return False
        exe = Path(tokens[index].replace("\\", "/")).name.lower().removesuffix(".exe")
    if exe not in _SHELL_EXECUTABLES:
        return False
    for arg in tokens[index + 1 :]:
        lowered = arg.lower()
        if lowered in {"-c", "/c", "-command", "-encodedcommand", "-enc"}:
            return True
        if (
            lowered.startswith("-")
            and not lowered.startswith("--")
            and "c" in lowered[1:]
        ):
            return True
    return False


def _validate_generated_mirror_command(
    value: Any,
    *,
    field_path: str,
    canonical_sources: Sequence[str],
    mirror_paths: Sequence[str],
    generator_sources: Sequence[str],
    fail: Any,
) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or not value:
        raise fail(
            field_path,
            f"must be a sequence of 1..{GENERATED_MIRROR_MAX_COMMAND_TOKENS} scalar argv tokens",
        )
    if len(value) > GENERATED_MIRROR_MAX_COMMAND_TOKENS:
        raise fail(
            field_path,
            f"exceeds the maximum of {GENERATED_MIRROR_MAX_COMMAND_TOKENS} argv tokens",
        )
    tokens: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise fail(field_path, "must contain non-empty string argv tokens")
        if len(item.encode("utf-8", errors="strict")) > MAX_SCALAR_BYTES:
            raise fail(field_path, "argv token exceeds the supported size")
        if any(ord(char) < 32 or ord(char) == 127 for char in item):
            raise fail(field_path, "argv tokens must not contain control characters")
        tokens.append(item)
    if _is_shell_wrapper_command(tokens):
        raise fail(
            field_path,
            "shell wrapper commands (-c / /c) are not permitted; pass argv directly",
        )
    for idx, token in enumerate(tokens):
        candidate = token
        if idx > 0 and token.startswith("--") and "=" in token:
            candidate = token.split("=", 1)[1]
        elif idx > 0 and token.startswith("-"):
            continue
        is_abs = (
            candidate.startswith("/")
            or candidate.startswith("\\")
            or (len(candidate) >= 2 and candidate[1] == ":")
        )
        has_sep = "/" in candidate or "\\" in candidate
        is_dot = candidate.startswith(".")
        has_script_ext = (
            Path(candidate.replace("\\", "/")).suffix.lower() in _SCRIPT_EXTENSIONS
        )
        if idx == 0 and is_abs:
            # Allow an absolute interpreter path (e.g. /usr/bin/python3),
            # while rejecting repo-external script paths later.
            continue
        if has_sep or is_dot or has_script_ext:
            normalized = _normalize_mirror_repo_path(
                candidate,
                field_path=field_path,
                fail=fail,
                allow_leading_dot_slash=True,
            )
            if idx == 0:
                if not _mirror_path_covered_by(normalized, generator_sources):
                    raise fail(
                        field_path,
                        f"relative executable '{normalized}' must be covered by generator_sources",
                    )
            else:
                covered_by_data = not has_script_ext and (
                    _mirror_path_covered_by(normalized, canonical_sources)
                    or _mirror_path_covered_by(normalized, mirror_paths)
                )
                if not covered_by_data and not _mirror_path_covered_by(
                    normalized, generator_sources
                ):
                    raise fail(
                        field_path,
                        f"relative script token '{normalized}' must be covered by generator_sources",
                    )
    return tuple(tokens)


def _validate_generated_mirror_rule_fields(
    *,
    name: Any,
    canonical_sources: Any,
    mirror_paths: Any,
    generator_sources: Any,
    generator_command: Any,
    timeout_seconds: Any,
    field_prefix: str,
    fail: Any,
) -> tuple[
    str, tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...], int
]:
    if not isinstance(name, str) or not _KEY_PATTERN.fullmatch(name):
        raise fail(
            field_prefix,
            "rule name must use lower-case letters, digits, and underscores",
        )
    norm_canonical = _validate_generated_mirror_path_list(
        canonical_sources, field_path=f"{field_prefix}.canonical_sources", fail=fail
    )
    norm_mirror = _validate_generated_mirror_path_list(
        mirror_paths, field_path=f"{field_prefix}.mirror_paths", fail=fail
    )
    norm_generator = _validate_generated_mirror_path_list(
        generator_sources, field_path=f"{field_prefix}.generator_sources", fail=fail
    )
    for m_path in norm_mirror:
        for c_path in norm_canonical:
            if _mirror_paths_overlap(m_path, c_path):
                raise fail(
                    f"{field_prefix}.mirror_paths",
                    f"mirror path '{m_path}' must be disjoint from canonical_sources '{c_path}'",
                )
        for g_path in norm_generator:
            if _mirror_paths_overlap(m_path, g_path):
                raise fail(
                    f"{field_prefix}.mirror_paths",
                    f"mirror path '{m_path}' must be disjoint from generator_sources '{g_path}'",
                )
    norm_command = _validate_generated_mirror_command(
        generator_command,
        field_path=f"{field_prefix}.generator_command",
        canonical_sources=norm_canonical,
        mirror_paths=norm_mirror,
        generator_sources=norm_generator,
        fail=fail,
    )
    norm_timeout = _positive_int_field(
        timeout_seconds,
        f"{field_prefix}.timeout_seconds",
        GENERATED_MIRROR_DEFAULT_TIMEOUT_SECONDS,
        ceiling=GENERATED_MIRROR_MAX_TIMEOUT_SECONDS,
        fail=fail,
    )
    return (
        name,
        norm_canonical,
        norm_mirror,
        norm_generator,
        norm_command,
        norm_timeout,
    )


def _build_generated_mirrors(
    value: Any, lines: Mapping[str, int], *, source: str, fail: Any
) -> tuple[GeneratedMirrorRule, ...]:
    if value is None:
        return ()
    mapping = _mapping_field(
        value, "advanced.generated_mirrors", source=source, fail=fail
    )
    if len(mapping) > GENERATED_MIRROR_MAX_RULES:
        raise fail(
            "advanced.generated_mirrors",
            f"exceeds the maximum of {GENERATED_MIRROR_MAX_RULES} rules",
        )
    rules: list[GeneratedMirrorRule] = []
    seen_mirror_paths: list[tuple[str, str]] = []
    for rule_name, raw_rule in mapping.items():
        if not isinstance(rule_name, str) or not _KEY_PATTERN.fullmatch(rule_name):
            raise fail(
                "advanced.generated_mirrors",
                f"rule name '{rule_name}' must use lower-case letters, digits, and underscores",
            )
        field_prefix = f"advanced.generated_mirrors.{rule_name}"
        if raw_rule is None:
            raise fail(field_prefix, "must be a mapping")
        rule_mapping = _mapping_field(raw_rule, field_prefix, source=source, fail=fail)
        _reject_unknown_fields(
            rule_mapping,
            ("advanced", "generated_mirrors", rule_name),
            lines,
            source=source,
            supported=GENERATED_MIRROR_RULE_FIELDS,
        )
        (
            _,
            norm_canonical,
            norm_mirror,
            norm_generator,
            norm_command,
            norm_timeout,
        ) = _validate_generated_mirror_rule_fields(
            name=rule_name,
            canonical_sources=rule_mapping.get("canonical_sources"),
            mirror_paths=rule_mapping.get("mirror_paths"),
            generator_sources=rule_mapping.get("generator_sources"),
            generator_command=rule_mapping.get("generator_command"),
            timeout_seconds=rule_mapping.get("timeout_seconds"),
            field_prefix=field_prefix,
            fail=fail,
        )
        for m_path in norm_mirror:
            for prior_rule, prior_path in seen_mirror_paths:
                if _mirror_paths_overlap(m_path, prior_path):
                    raise fail(
                        f"{field_prefix}.mirror_paths",
                        f"mirror path '{m_path}' overlaps rule '{prior_rule}' path '{prior_path}'",
                    )
            seen_mirror_paths.append((rule_name, m_path))
        rules.append(
            GeneratedMirrorRule(
                name=rule_name,
                canonical_sources=norm_canonical,
                mirror_paths=norm_mirror,
                generator_sources=norm_generator,
                generator_command=norm_command,
                timeout_seconds=norm_timeout,
            )
        )
    return tuple(rules)


def _bounded_echo(value: str) -> str:
    text = value.strip()
    if len(text) <= MAX_ECHO_BYTES:
        return text
    return f"{text[:MAX_ECHO_BYTES]}..."


@dataclass(frozen=True)
class Provenance:
    """Where one resolved value came from."""

    source: str
    detail: str


@dataclass(frozen=True)
class ResolvedInference:
    """The effective, validated inference configuration and its provenance."""

    backend: str
    model: str
    base_url: str
    allow_custom_endpoint: bool
    credential_env: str | None
    credential_required: bool
    credential_present: bool
    runner_kind: str
    inference_location: str
    upstream_provider: str | None
    timeout_seconds: float | None
    provenance: Mapping[str, Provenance]
    reasoning: str | None = None
    reasoning_effort: str | None = None
    discarded_option_sources: tuple[Provenance, ...] = ()
    capability_profile: str | None = None
    capability_catalog_digest: str | None = None
    limits: StageLimits = field(default_factory=StageLimits)

    def source_of(self, field_name: str) -> Provenance:
        return self.provenance[field_name]

    def authorizes_custom_endpoint(self, base_url: str) -> bool:
        """Bind file permission by exact URL text, ignoring trailing slashes.

        Do not equate host case, explicit default ports, or other URL changes:
        those overrides need their own opt-in. Endpoint safety is validated
        separately before provider dispatch.
        """

        return self.allow_custom_endpoint and (
            base_url.rstrip("/") == self.base_url.rstrip("/")
        )


class ProviderEnvironment(Mapping[str, str]):
    """Restrict environment names without copying or probing unrelated keys."""

    def __init__(self, source: Mapping[str, str], allowed: frozenset[str]):
        self._source = source
        self._allowed = allowed

    def __getitem__(self, name: str) -> str:
        if name not in self._allowed:
            raise KeyError(name)
        return self._source[name]

    def __iter__(self) -> Iterator[str]:
        return (name for name in self._source if name in self._allowed)

    def __len__(self) -> int:
        return sum(1 for _ in self)


def resolve_inference(
    configuration: ProductConfiguration | None = None,
    *,
    cli_provider: str | None = None,
    cli_model: str | None = None,
    cli_reasoning: str | None = None,
    cli_limits: Mapping[str, object] | None = None,
    cli_provider_options: Mapping[str, Mapping[str, object]] | None = None,
    environ: Mapping[str, str] | None = None,
    defer_credentials: bool = False,
    stage: str = "primary",
    native_stage_route: RouteLayer | None = None,
    inherited_primary: RouteLayer | None = None,
) -> ResolvedInference:
    """Resolve the effective backend and model from the documented precedence.

    Callers applying further endpoint or key overrides must defer credential
    resolution and validate the final route before looking up the selected key.
    """

    configuration = (
        configuration if configuration is not None else default_configuration()
    )
    environment = os.environ if environ is None else environ
    _reject_retired_provider_environment(environment)

    def explicit(raw: str | None, option: str) -> RouteValue | None:
        choice = _first_non_empty(((raw, Provenance("command line", option)),))
        return (
            RouteValue(choice[0], choice[1].source, choice[1].detail)
            if choice
            else None
        )

    def native(raw: str | None, path: str) -> RouteValue | None:
        if raw is None:
            return None
        return RouteValue(raw, "configuration file", f"{configuration.source} {path}")

    native_backend = configuration.inference.backend
    native_model = configuration.inference.model
    shared_layers = (
        configuration.shared_routes.layers(stage)
        if configuration.shared_routes is not None
        else ()
    )
    try:
        layers = (
            RouteLayer(
                explicit(cli_provider, "--provider"),
                explicit(cli_model, "--model"),
                explicit(cli_reasoning, "--reasoning"),
                cli_provider_options or {},
                ("command line", "--provider-options")
                if cli_provider_options
                else None,
                parse_limits(cli_limits or {}, source="invocation", text=True),
            ),
            *review_environment_layers(environment, stage),
            *shared_layers,
            native_stage_route or RouteLayer(),
            RouteLayer(
                native(native_backend, configuration.review_backend_path),
                native(native_model, configuration.review_model_path),
                limits=configuration.advanced.resources.stage_limits,
            ),
            # An opt-in discovery stage may specify only a model or effort.
            # Its parent is the final fallback, never an executable default.
            inherited_primary or RouteLayer(),
        )
        candidate = next(
            (layer.provider for layer in layers if layer.provider is not None), None
        )
        if candidate is not None:
            _normalize_backend(
                candidate.value,
                provenance=Provenance(candidate.source, candidate.detail),
                configuration=configuration,
            )
            if (
                candidate.value.casefold() == "fixture"
                and candidate.source != "command line"
            ):
                raise LLMRouteError(
                    "llm_route_incompatible",
                    "fixture routes require explicit invocation selection",
                )
        provider_value, model_value = resolve_route(layers, stage=stage)
    except LLMRouteError as exc:
        raise ConfigurationError(
            str(exc), field=f"llm.{stage}", diagnostic=exc.diagnostic
        ) from exc
    provenance = {
        "backend": Provenance(provider_value.source, provider_value.detail),
        "model": Provenance(model_value.source, model_value.detail),
    }
    backend = provider_value.value.casefold()
    # Transport options in native policy do not automatically migrate to a
    # different explicitly selected backend. Refuse the incompatible config;
    # never borrow the endpoint or credential alias from the old route.
    if native_backend != backend and (
        configuration.advanced.endpoint.base_url is not None
        or configuration.advanced.endpoint.credential_env is not None
    ):
        raise ConfigurationError(
            "llm_route_incompatible: provider override conflicts with a configured native endpoint or credential slot",
            field=f"llm.{stage}",
            diagnostic="llm_route_incompatible",
        )
    defaults = backend_defaults(backend)
    model = model_value.value
    _validate_model(
        model,
        backend=backend,
        provenance=provenance["model"],
        configuration=configuration,
    )

    base_url, base_url_provenance = _resolve_endpoint(
        configuration, backend=backend, defaults=defaults
    )
    provenance["base_url"] = base_url_provenance
    allow_custom_endpoint = bool(
        backend == "openai-compatible"
        and configuration.advanced.endpoint.base_url is not None
        and configuration.advanced.endpoint.allow_custom_endpoint
    )
    provenance["allow_custom_endpoint"] = Provenance(
        "configuration file" if allow_custom_endpoint else "packaged default",
        f"{configuration.source} advanced.endpoint.allow_custom_endpoint"
        if allow_custom_endpoint
        else "custom OpenAI-compatible endpoints denied by default",
    )
    if backend == "openai-compatible":
        try:
            validate_openai_compatible_endpoint(
                base_url, allow_custom_endpoint=allow_custom_endpoint
            )
        except ValueError as exc:
            raise _located(
                configuration, "advanced.endpoint.base_url", str(exc)
            ) from exc

    if (
        backend == "openai-compatible"
        and is_allowlisted_openai_compatible_endpoint(base_url)
        and not supports_first_party_chat_endpoint(base_url)
    ):
        raise ConfigurationError(
            "llm_route_incompatible: first-party profile must use Chat Completions",
            field=f"llm.{stage}",
            diagnostic="llm_route_incompatible",
        )

    if cli_provider_options and backend not in cli_provider_options:
        raise ConfigurationError(
            "llm_route_incompatible: invocation provider_options do not match the selected backend",
            field=f"llm.{stage}",
            diagnostic="llm_route_incompatible",
        )

    discarded: list[Provenance] = []
    reasoning_value: RouteValue | None = None
    option_values: Mapping[str, object] = {}
    option_source: tuple[str, str] | None = None
    have_native_options = False
    for index, layer in enumerate(layers):
        if reasoning_value is None and layer.reasoning is not None:
            if options_apply_to_route(layers, index, backend=backend, model=model):
                reasoning_value = layer.reasoning
            else:
                discarded.append(
                    Provenance(layer.reasoning.source, layer.reasoning.detail)
                )
        if not have_native_options and layer.provider_options:
            # Report the source even when only the old provider has an option map.
            if not options_apply_to_route(layers, index, backend=backend, model=model):
                if layer.options_source is not None:
                    discarded.append(Provenance(*layer.options_source))
            elif backend in layer.provider_options:
                option_values = layer.provider_options[backend]
                option_source = layer.options_source
                have_native_options = True
    if reasoning_value is not None:
        provenance["reasoning"] = Provenance(
            reasoning_value.source, reasoning_value.detail
        )
    if option_source is not None:
        provenance["provider_options"] = Provenance(*option_source)
    try:
        reasoning = reasoning_value.value if reasoning_value else None
        if backend in NATIVE_CLI_BACKENDS:
            effective_reasoning = native_cli_effort(
                backend, model, reasoning, option_values
            )
        elif backend == "ollama-cli":
            effective_reasoning = _ollama_cli_thinking(reasoning, option_values)
        else:
            effective_reasoning = openai_chat_reasoning_effort(
                model=model,
                first_party=(
                    backend in OPENAI_CHAT_BACKENDS
                    and supports_first_party_chat_endpoint(base_url)
                ),
                reasoning=reasoning,
                provider_options=option_values,
            )
    except ProviderError as exc:
        raise ConfigurationError(
            str(exc), field=f"llm.{stage}", diagnostic="llm_route_incompatible"
        ) from exc
    except LLMRouteError as exc:
        raise ConfigurationError(
            str(exc), field=f"llm.{stage}", diagnostic=exc.diagnostic
        ) from exc

    credential_env = defaults.credential_env
    configured_credential = configuration.advanced.endpoint.credential_env
    if configured_credential is not None:
        if backend != "openai-compatible":
            raise ConfigurationError(
                "advanced.endpoint.credential_env is only supported for backend "
                f"'openai-compatible'; backend '{backend}' reads "
                f"{defaults.credential_env or 'no credential'}",
                source=configuration.source,
                field="advanced.endpoint.credential_env",
                line=configuration.line_of("advanced.endpoint.credential_env"),
            )
        credential_env = configured_credential
        provenance["credential_env"] = Provenance(
            "configuration file",
            f"{configuration.source} advanced.endpoint.credential_env",
        )
    else:
        provenance["credential_env"] = Provenance(
            "packaged default", f"packaged default for backend '{backend}'"
        )
    if not defer_credentials:
        configuration.validate_role_credentials(
            base_url, credential_env if defaults.credential_required else None
        )
    provenance["runner_kind"] = Provenance(
        "packaged default", f"packaged default for backend '{backend}'"
    )

    upstream_provider = _resolve_upstream(
        configuration,
        backend=backend,
        model=model,
        defaults=defaults,
    )
    try:
        operational_limits = resolve_limits(
            layers,
            backend=backend,
            default_timeout=_resolve_timeout(configuration, defaults=defaults),
        )
    except LLMRouteError as exc:
        raise ConfigurationError(
            str(exc), field=f"llm.{stage}", diagnostic=exc.diagnostic
        ) from exc
    if (
        backend in NATIVE_CLI_BACKENDS
        and operational_limits.wire_output_tokens is not None
    ):
        raise ConfigurationError(
            "native CLI does not support an explicit wire output token cap",
            field=f"llm.{stage}",
            diagnostic="llm_route_incompatible",
        )
    if backend == "ollama-cli" and operational_limits.wire_output_tokens is not None:
        raise ConfigurationError(
            "llm_route_incompatible: Ollama CLI cannot enforce max_output_tokens. "
            "Select provider_default or an API backend.",
            field=f"llm.{stage}",
            diagnostic="llm_route_incompatible",
        )
    timeout_seconds = operational_limits.timeout_seconds
    local_inference = (
        backend == "fixture"
        or _is_loopback_url(base_url)
        or (backend == "ollama-cli" and not is_ollama_cloud_tag(model))
    )
    credential_present = bool(
        not defer_credentials
        and defaults.credential_required
        and credential_env
        and environment.get(credential_env, "").strip()
    )
    return ResolvedInference(
        backend=backend,
        model=model,
        base_url=base_url,
        allow_custom_endpoint=allow_custom_endpoint,
        credential_env=credential_env,
        credential_required=defaults.credential_required,
        credential_present=credential_present,
        runner_kind=defaults.runner_kind,
        inference_location="local" if local_inference else "remote",
        upstream_provider=upstream_provider,
        timeout_seconds=timeout_seconds,
        provenance=provenance,
        limits=operational_limits.for_stage(stage),
        reasoning=reasoning_value.value if reasoning_value is not None else None,
        reasoning_effort=effective_reasoning,
        discarded_option_sources=tuple(discarded),
        capability_profile=(
            CHAT_PROFILE
            if backend in OPENAI_CHAT_BACKENDS and effective_reasoning is not None
            else None
        ),
        capability_catalog_digest=(
            capability_catalog_sha256()
            if backend in OPENAI_CHAT_BACKENDS and effective_reasoning is not None
            else None
        ),
    )


def _ollama_cli_thinking(
    reasoning: str | None, provider_options: Mapping[str, object]
) -> str | None:
    if reasoning is not None or set(provider_options) - {"think"}:
        raise LLMRouteError(
            "llm_route_incompatible",
            "Ollama CLI accepts only provider_options.ollama-cli.think",
        )
    if not provider_options:
        return None
    value = provider_options["think"]
    if type(value) is bool:
        return str(value).lower()
    if isinstance(value, str) and value in {"true", "false", "low", "medium", "high"}:
        return value
    raise LLMRouteError("llm_route_incompatible", "invalid Ollama CLI think value")


def _first_non_empty(
    candidates: Sequence[tuple[str | None, Provenance]],
) -> tuple[str, Provenance] | None:
    for raw, provenance in candidates:
        if raw is None:
            continue
        if not isinstance(raw, str):
            raise ConfigurationError(
                f"{provenance.detail} must be a string", source=provenance.source
            )
        value = raw.strip()
        if not value:
            continue
        return value, provenance
    return None


def _normalize_backend(
    raw: str,
    *,
    provenance: Provenance,
    configuration: ProductConfiguration,
) -> str:
    candidate = raw.strip().casefold()
    defaults = BACKEND_DEFAULTS.get(candidate)
    if defaults is not None:
        return candidate
    legacy = {
        "ollama": "local-ollama",
        "local": "local-ollama",
        "local_ollama": "local-ollama",
        "cloud": "cloud-ollama",
        "cloud_ollama": "cloud-ollama",
        "ollama-cloud": "cloud-ollama",
    }
    from_file = provenance.source == "configuration file"
    field_path = "inference.backend" if from_file else None
    replacement = legacy.get(candidate)
    if replacement is not None:
        remedy = (
            f"use '{replacement}'"
            if from_file
            else f"set inference.backend in {DEFAULT_CONFIG_FILENAME} to "
            f"'{replacement}'"
        )
        message = (
            f"backend '{_bounded_echo(raw)}' from {provenance.detail} is not a "
            f"canonical backend; {remedy}"
        )
    else:
        guidance = (
            ""
            if from_file
            else f"; set inference.backend in {DEFAULT_CONFIG_FILENAME} to one of these"
        )
        message = (
            f"backend '{_bounded_echo(raw)}' from {provenance.detail} is not "
            f"supported; supported backends are "
            f"{', '.join(documented_backend_names())}{guidance}"
        )
    raise _incompatible_route(configuration, provenance, field_path, message)


def _incompatible_route(
    configuration: ProductConfiguration,
    provenance: Provenance,
    field_path: str | None,
    message: str,
) -> ConfigurationError:
    return ConfigurationError(
        f"llm_route_incompatible: {message}",
        source=configuration.source if field_path else provenance.source,
        field=field_path,
        line=configuration.line_of(field_path) if field_path else None,
        diagnostic="llm_route_incompatible",
    )


def _located(
    configuration: ProductConfiguration,
    field_path: str | None,
    message: str,
) -> ConfigurationError:
    if field_path is None:
        return ConfigurationError(message)
    return ConfigurationError(
        message,
        source=configuration.source,
        field=field_path,
        line=configuration.line_of(field_path),
    )


_MODEL_REQUIREMENTS: Mapping[str, str] = {
    "gemini": "use a bare generateContent model ID",
    "local-ollama": (
        "local-ollama models are Ollama slugs without a vendor prefix and must "
        "not use the ':cloud' suffix"
    ),
    "cloud-ollama": ("cloud-ollama models are Ollama slugs without a vendor prefix"),
    "ollama-cli": "ollama-cli requires an explicit Ollama model slug",
    "openrouter": (
        "openrouter models use a 'vendor/model' slug and must not use the "
        "':cloud' suffix"
    ),
    "openai": "openai requires an explicit model identifier",
    "openai-compatible": (
        "openai-compatible models are non-empty identifiers such as 'gpt-4o-mini'"
    ),
    "fixture": "fixture models are non-empty identifiers",
}


def _validate_model(
    model: str,
    *,
    backend: str,
    provenance: Provenance,
    configuration: ProductConfiguration,
) -> None:
    if len(model.encode("utf-8", errors="strict")) > MAX_SCALAR_BYTES:
        raise _model_error(
            configuration,
            provenance,
            backend,
            "model exceeds the supported size",
        )
    if model.startswith("-"):
        raise _model_error(
            configuration,
            provenance,
            backend,
            "model must not start with '-'",
        )
    if backend == "gemini" and not valid_gemini_model(model):
        raise _model_error(
            configuration,
            provenance,
            backend,
            "Gemini requires a bare model ID",
        )
    if backend == "openrouter":
        if ":cloud" in model:
            raise _model_error(
                configuration,
                provenance,
                backend,
                "an Ollama cloud model cannot be reinterpreted as an openrouter model",
            )
        if not _OPENROUTER_MODEL_PATTERN.fullmatch(model):
            raise _model_error(
                configuration,
                provenance,
                backend,
                "an Ollama model slug cannot be reinterpreted as an openrouter model",
            )
        return
    if backend in {"local-ollama", "cloud-ollama", "ollama-cli"}:
        if "/" in model:
            raise _model_error(
                configuration,
                provenance,
                backend,
                "an openrouter slug cannot be reinterpreted as an Ollama model",
            )
        if ":cloud" in model and backend == "local-ollama":
            raise _model_error(
                configuration,
                provenance,
                backend,
                "a ':cloud' model requires backend 'cloud-ollama'",
            )
        if not _OLLAMA_MODEL_PATTERN.fullmatch(model):
            raise _model_error(
                configuration,
                provenance,
                backend,
                "model is not a valid Ollama model slug",
            )
        return
    if ":cloud" in model and backend != "cloud-ollama":
        raise _model_error(
            configuration,
            provenance,
            backend,
            "a ':cloud' model requires backend 'cloud-ollama'",
        )


def _model_error(
    configuration: ProductConfiguration,
    provenance: Provenance,
    backend: str,
    problem: str,
) -> ConfigurationError:
    from_file = provenance.source == "configuration file"
    field_path = configuration.review_model_path
    remedy = (
        f"Update {field_path} in {configuration.source} or set REVIEWSENSEI_MODEL "
        f"to a model valid for '{backend}'."
        if from_file
        else f"Pass --model or set REVIEWSENSEI_MODEL to a model valid for '{backend}'."
    )
    origin = (
        f"{field_path} from the configuration file"
        if from_file
        else f"model from {provenance.detail}"
    )
    message = (
        f"{origin} is not valid for backend '{backend}': {problem}; "
        f"{_MODEL_REQUIREMENTS.get(backend, '')}. "
        f"{remedy}"
    )
    return _incompatible_route(
        configuration, provenance, field_path if from_file else None, message
    )


def _resolve_endpoint(
    configuration: ProductConfiguration,
    *,
    backend: str,
    defaults: BackendDefaults,
) -> tuple[str, Provenance]:
    endpoint = configuration.advanced.endpoint
    if backend in NATIVE_CLI_BACKENDS and (
        endpoint.base_url is not None or endpoint.allow_custom_endpoint
    ):
        raise ConfigurationError(
            "native CLI cannot inherit HTTP endpoint options",
            diagnostic="llm_route_incompatible",
        )
    if backend == "ollama-cli" and (
        endpoint.base_url is not None or endpoint.allow_custom_endpoint
    ):
        raise _located(
            configuration,
            "advanced.endpoint.base_url",
            "Ollama CLI uses the local daemon and does not take HTTP endpoint options",
        )
    if backend == "openai":
        try:
            require_openai_chat_endpoint(
                defaults.base_url if endpoint.base_url is None else endpoint.base_url,
                allow_custom_endpoint=endpoint.allow_custom_endpoint,
            )
        except LLMRouteError as exc:
            field = (
                "advanced.endpoint.allow_custom_endpoint"
                if endpoint.allow_custom_endpoint
                else "advanced.endpoint.base_url"
            )
            raise ConfigurationError(
                str(exc),
                diagnostic=exc.diagnostic,
                field=field,
                source=configuration.source,
                line=configuration.line_of(field),
            ) from exc
        if endpoint.base_url is not None:
            return endpoint.base_url, Provenance(
                "configuration file",
                f"{configuration.source} advanced.endpoint.base_url",
            )
    if backend == "gemini":
        if endpoint.allow_custom_endpoint:
            raise _located(
                configuration,
                "advanced.endpoint.allow_custom_endpoint",
                "Gemini requires its fixed HTTPS endpoint",
            )
        if endpoint.base_url is not None:
            try:
                require_gemini_endpoint(endpoint.base_url)
            except ReviewInputError as exc:
                raise _located(
                    configuration, "advanced.endpoint.base_url", str(exc)
                ) from exc
            return GEMINI_BASE_URL, Provenance(
                "configuration file",
                f"{configuration.source} advanced.endpoint.base_url",
            )
    if endpoint.base_url is None:
        return defaults.base_url, Provenance(
            "packaged default", f"packaged default for backend '{backend}'"
        )
    if backend == "openrouter":
        if not is_allowlisted_openrouter_endpoint(endpoint.base_url):
            raise _located(
                configuration,
                "advanced.endpoint.base_url",
                "openrouter keeps its allowlisted packaged endpoint; a custom "
                "endpoint cannot be retained or routing restrictions relaxed",
            )
        return endpoint.base_url, Provenance(
            "configuration file",
            f"{configuration.source} advanced.endpoint.base_url",
        )
    if not endpoint.allow_custom_endpoint:
        raise _located(
            configuration,
            "advanced.endpoint.base_url",
            "advanced.endpoint.allow_custom_endpoint: true is required to select "
            "a custom endpoint; no custom endpoint is enabled implicitly",
        )
    _validate_transport(endpoint.base_url, configuration=configuration)
    return endpoint.base_url, Provenance(
        "configuration file", f"{configuration.source} advanced.endpoint.base_url"
    )


def _validate_transport(url: str, *, configuration: ProductConfiguration) -> None:
    def fail(message: str) -> ConfigurationError:
        return _located(configuration, "advanced.endpoint.base_url", message)

    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise fail("advanced.endpoint.base_url must use http or https")
    if parsed.query or parsed.fragment:
        raise fail("advanced.endpoint.base_url must not contain a query or fragment")
    if not parsed.hostname:
        raise fail("advanced.endpoint.base_url must include a host")
    if parsed.username or parsed.password:
        raise fail("advanced.endpoint.base_url must not contain credentials")
    try:
        parsed.port
    except ValueError as exc:
        raise fail("advanced.endpoint.base_url contains an invalid port") from exc
    if parsed.scheme == "http" and not _is_plaintext_transport_allowed(parsed.hostname):
        raise fail(
            "advanced.endpoint.base_url must use https for a non-local host; "
            "plaintext transport is limited to loopback names, private IPv4 "
            "literals, and .local or .internal names"
        )


def _is_plaintext_transport_allowed(hostname: str) -> bool:
    host = hostname.casefold()
    if host in _LOOPBACK_HOSTS:
        return True
    if _is_private_ipv4_literal(host):
        return True
    return host.endswith(".local") or host.endswith(".internal")


def _is_private_ipv4_literal(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != 4 or not all(part.isascii() and part.isdigit() for part in parts):
        return False
    octets = [int(part) for part in parts]
    if any(octet > 255 for octet in octets):
        return False
    if octets[0] in {10, 127}:
        return True
    if octets[0] == 192 and octets[1] == 168:
        return True
    return octets[0] == 172 and 16 <= octets[1] <= 31


def _is_loopback_url(url: str) -> bool:
    if not url:
        return False
    hostname = (urlsplit(url).hostname or "").casefold()
    return hostname in _LOOPBACK_HOSTS or hostname.startswith("127.")


def _resolve_upstream(
    configuration: ProductConfiguration,
    *,
    backend: str,
    model: str,
    defaults: BackendDefaults,
) -> str | None:
    configured = configuration.advanced.routing.upstream_provider
    if configured is not None and backend != "openrouter":
        raise _located(
            configuration,
            "advanced.routing.upstream_provider",
            "advanced.routing.upstream_provider applies only to backend "
            f"'openrouter'; the effective backend is '{backend}'",
        )
    if backend != "openrouter":
        return None
    hosted = published_hosted_openrouter_models()
    if model in hosted:
        try:
            return hosted_openrouter_upstream(model, configured_upstream=configured)
        except ReviewInputError as exc:
            raise _located(
                configuration,
                "advanced.routing.upstream_provider",
                f"'{configured}' does not match the documented upstream "
                f"'{_documented_upstream(model)}' for model '{model}'; routing "
                "restrictions cannot be relaxed",
            ) from exc
    return configured if configured is not None else defaults.upstream_provider


def _documented_upstream(model: str) -> str:
    return hosted_openrouter_upstream(model)


def _resolve_timeout(
    configuration: ProductConfiguration, *, defaults: BackendDefaults
) -> float | None:
    configured = configuration.advanced.resources.timeout_seconds
    if configured is not None:
        return configured
    return defaults.timeout_seconds


def retired_environment_settings(
    environ: Mapping[str, str], *, include_provider_overrides: bool = True
) -> tuple[str, ...]:
    """Return retired settings present in the environment with non-empty values."""

    candidates: dict[str, str] = dict(RETIRED_BEHAVIOR_ENVIRONMENT_SETTINGS)
    if include_provider_overrides:
        candidates.update(RETIRED_ENVIRONMENT_SETTINGS)
    return tuple(
        sorted(
            name
            for name in candidates
            if isinstance(environ.get(name), str) and environ.get(name, "").strip()
        )
    )


def retired_environment_remedies(
    environ: Mapping[str, str], *, include_provider_overrides: bool = True
) -> tuple[tuple[str, str], ...]:
    """Return retired settings and their replacements, sorted by setting name."""

    candidates: dict[str, str] = dict(RETIRED_BEHAVIOR_ENVIRONMENT_SETTINGS)
    if include_provider_overrides:
        candidates.update(RETIRED_ENVIRONMENT_SETTINGS)
    return tuple(
        (name, candidates[name])
        for name in sorted(candidates)
        if isinstance(environ.get(name), str) and environ.get(name, "").strip()
    )


# The retired setup configuration file was a closed, flat scalar document: one
# ``key: value`` line per setting, no nesting and no sequences. The one-time
# import reads exactly that format with a bounded line parser instead of the
# canonical loader so the Worker can mirror the same algorithm and render
# byte-identical output for the same input, and so every value the import
# cannot translate is reported in the file instead of guessed at.

LEGACY_SETUP_IMPORT_MAX_LINES = 256
LEGACY_SETUP_IMPORT_MAX_LINE_BYTES = 1_024
LEGACY_SETUP_IMPORT_NOTE_LIMIT = 8

_LEGACY_SETUP_BACKEND_ALIASES: Mapping[str, str] = {
    "ollama": "local-ollama",
    "local": "local-ollama",
    "local-ollama": "local-ollama",
    "local_ollama": "local-ollama",
    "cloud": "cloud-ollama",
    "cloud-ollama": "cloud-ollama",
    "cloud_ollama": "cloud-ollama",
    "ollama-cloud": "cloud-ollama",
    "openrouter": "openrouter",
    "openai": "openai-compatible",
}
_LEGACY_SETUP_BASE_URLS: Mapping[str, str] = {
    "local-ollama": "http://127.0.0.1:11434/api",
    "cloud-ollama": "https://ollama.com/api",
}
_LEGACY_SETUP_BEHAVIOR_KEYS = (
    "auto_review",
    "github_writes",
    "auto_approve",
    "mention_replies",
    "learning_proposals",
    "learning_prs",
    "upload_artifacts",
)
_LEGACY_SETUP_IMPORTED_KEYS = frozenset(
    {
        "provider",
        "provider_mode",
        "model",
        "local_model",
        "cloud_model",
        "base_url",
        "cloud_base_url",
        "schema",
        *_LEGACY_SETUP_BEHAVIOR_KEYS,
    }
)


@dataclass(frozen=True)
class LegacySetupImport:
    """One bounded translation of the retired setup configuration file."""

    content: str
    carried: tuple[str, ...]
    notes: tuple[str, ...]


def _legacy_setup_scalar(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"'}:
        return raw[1:-1]
    return raw


def _legacy_setup_quoted(value: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]*", value):
        return value
    return "'" + value.replace("'", "''") + "'"


def _legacy_setup_values(content: object) -> tuple[dict[str, str], list[str]]:
    if not isinstance(content, str):
        return {}, ["the retired file could not be read"]
    try:
        size = len(content.encode("utf-8", errors="strict"))
    except UnicodeEncodeError:
        return {}, ["the retired file is not valid UTF-8"]
    if size > MAX_CONFIG_BYTES:
        return {}, ["the retired file is larger than the import bound"]
    lines = content.splitlines()
    if len(lines) > LEGACY_SETUP_IMPORT_MAX_LINES:
        return {}, ["the retired file is longer than the import bound"]
    values: dict[str, str] = {}
    notes: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if (
            len(line.encode("utf-8", errors="replace"))
            > LEGACY_SETUP_IMPORT_MAX_LINE_BYTES
        ):
            notes.append("a line longer than the import bound was not imported")
            continue
        key, separator, raw = stripped.partition(":")
        key = key.strip()
        if not separator or not _KEY_PATTERN.fullmatch(key):
            notes.append(f"the line '{_bounded_echo(stripped)}' was not imported")
            continue
        if key in values:
            notes.append(f"'{key}' is repeated; the first value was kept")
            continue
        values[key] = _legacy_setup_scalar(raw.strip())
    return values, notes


def import_legacy_setup_configuration(content: object) -> LegacySetupImport:
    """Translate the retired flat setup configuration into .reviewsensei.yml.

    The retired file was never read by a runtime; this is the one bounded
    import that preserves the explicit choices an operator made in it. Values
    the import cannot translate are reported as comments in the rendered file
    and never guessed at. The rendered document keeps the current setup marker
    and is deliberately not the generated minimal bytes: the installation
    becomes the operator's custom configuration, exactly as for any hand-edited
    file.
    """

    values, notes = _legacy_setup_values(content)
    if "schema" in values:
        # A canonical document at the retired path is not a flat legacy file:
        # translate nothing rather than misread nested keys as retired ones.
        notes.append(
            "the retired path holds a canonical configuration; it was not imported"
        )
        values = {}

    def text(key: str) -> str | None:
        raw = values.get(key)
        if raw is None:
            return None
        value = raw.strip()
        return value or None

    def boolean(key: str) -> bool | None:
        raw = text(key)
        if raw is None:
            return None
        lowered = raw.lower()
        if lowered in {"true", "false"}:
            return lowered == "true"
        notes.append(
            f"'{key}': '{_bounded_echo(raw)}' is not a boolean and was not imported"
        )
        return None

    carried: list[str] = []

    backend: str | None = None
    for key in ("provider_mode", "provider"):
        raw = text(key)
        if raw is None:
            continue
        mapped = _LEGACY_SETUP_BACKEND_ALIASES.get(raw.lower())
        if mapped is None:
            notes.append(
                f"'{key}': '{_bounded_echo(raw)}' is not a backend; it was not imported"
            )
            continue
        if backend is None:
            backend = mapped
            carried.append("inference.backend")
    resolved_backend = backend or "local-ollama"

    model = text("model")
    selected_model_key = "model" if model is not None else None
    if model is None and resolved_backend in _LEGACY_SETUP_BASE_URLS:
        fallback_key = (
            "cloud_model" if resolved_backend == "cloud-ollama" else "local_model"
        )
        model = text(fallback_key)
        if model is not None:
            selected_model_key = fallback_key
    if model is not None:
        carried.append("inference.model")
    for key in ("local_model", "cloud_model"):
        if key != selected_model_key and key in values:
            notes.append(
                f"'{key}' is not imported; the selected backend uses inference.model"
            )

    endpoint: str | None = None
    selected_endpoint_key = {
        "local-ollama": "base_url",
        "cloud-ollama": "cloud_base_url",
    }.get(resolved_backend)
    for key, endpoint_backend in (
        ("base_url", "local-ollama"),
        ("cloud_base_url", "cloud-ollama"),
    ):
        raw_endpoint = text(key)
        if raw_endpoint is None:
            continue
        default_endpoint = _LEGACY_SETUP_BASE_URLS[endpoint_backend]
        if key == selected_endpoint_key:
            if raw_endpoint != default_endpoint:
                endpoint = raw_endpoint
                carried.append("advanced.endpoint.base_url")
            continue
        if raw_endpoint != default_endpoint:
            notes.append(
                f"'{key}' is not imported for this backend; set "
                "advanced.endpoint.base_url explicitly"
            )

    present_behavior = [key for key in _LEGACY_SETUP_BEHAVIOR_KEYS if key in values]

    automatic_reviews = boolean("auto_review")
    if automatic_reviews is not None:
        carried.append("github.automatic_reviews")
    writes = boolean("github_writes")
    if writes is not None:
        carried.append("github.writes")
    auto_approve = boolean("auto_approve")
    if auto_approve is not None:
        carried.append("github.reviews")
    mentions = boolean("mention_replies")
    if mentions is not None:
        carried.append("github.mentions")
    proposals = boolean("learning_proposals")
    learning_prs = boolean("learning_prs")
    if "learning_proposals" in values or "learning_prs" in values:
        carried.append("github.learning")
    artifacts_flag = boolean("upload_artifacts")
    if artifacts_flag is not None:
        carried.append("github.artifacts")

    for key in values:
        if key in _LEGACY_SETUP_IMPORTED_KEYS:
            continue
        replacement = RETIRED_FIELDS.get(key)
        if replacement is not None:
            notes.append(f"'{key}' was retired; {replacement}")
        else:
            notes.append(f"'{key}' is not a retired setup setting and was not imported")

    bounded_notes = notes[:LEGACY_SETUP_IMPORT_NOTE_LIMIT]
    if len(notes) > LEGACY_SETUP_IMPORT_NOTE_LIMIT:
        bounded_notes.append(
            f"{len(notes) - LEGACY_SETUP_IMPORT_NOTE_LIMIT} more import notes "
            "were omitted"
        )

    if not carried:
        lines = [
            "# ReviewSensei setup version: 5",
            "# The retired .github/review-sensei/config.yml is no longer read, and",
            "# this import did not translate anything from it. Review the retired",
            "# file, then delete it after merging.",
        ]
        body = ["schema: 1", "", "inference:", "  backend: local-ollama"]
    else:
        lines = [
            "# ReviewSensei setup version: 5",
            "# One-time import of the retired .github/review-sensei/config.yml,",
            "# which nothing reads any more. The settings below are this file's",
            "# policies now; review this diff, then delete the retired file",
            "# after merging.",
        ]
        body = ["schema: 1", "", "inference:", f"  backend: {resolved_backend}"]
        if model is not None:
            body.append(f"  model: {_legacy_setup_quoted(model)}")
        if present_behavior:
            body.extend(
                [
                    "",
                    "github:",
                    "  automatic_reviews: "
                    + _render_value(
                        True if automatic_reviews is None else automatic_reviews
                    ),
                    "  writes: " + _render_value(False if writes is None else writes),
                    "  reviews: "
                    + ("advisory" if auto_approve is False else "auto-approve"),
                    "  mentions: "
                    + _render_value(True if mentions is None else mentions),
                    "  learning: "
                    + (
                        "pull-requests"
                        if learning_prs
                        else "proposals"
                        if proposals
                        else "disabled"
                    ),
                    "  artifacts: " + ("diagnostics" if artifacts_flag else "none"),
                    "  operation_entry: enabled",
                ]
            )
        if endpoint is not None:
            body.extend(
                [
                    "",
                    "advanced:",
                    "  endpoint:",
                    f"    base_url: {_legacy_setup_quoted(endpoint)}",
                    "    allow_custom_endpoint: true",
                ]
            )
    lines.extend(f"# NOTE: {note}" for note in bounded_notes)
    lines.extend(body)
    return LegacySetupImport(
        content="\n".join(lines) + "\n",
        carried=tuple(carried),
        notes=tuple(notes),
    )


def _reject_retired_provider_environment(environ: Mapping[str, str]) -> None:
    for name, replacement in RETIRED_ENVIRONMENT_SETTINGS.items():
        value = environ.get(name)
        if isinstance(value, str) and value.strip():
            raise ConfigurationError(
                f"{name} is retired and has no effect; {replacement}",
                source="environment",
            )


@dataclass(frozen=True)
class CustomizationDirectories:
    """Selected conventional customization directories, or packaged defaults."""

    stages: Path | None
    categories: Path | None
    stage_overlays: Path | None = None

    def selected(self) -> tuple[tuple[str, Path], ...]:
        entries = []
        if self.stages is not None:
            entries.append(("stages", self.stages))
        if self.stage_overlays is not None:
            entries.append(("stage-overlays", self.stage_overlays))
        if self.categories is not None:
            entries.append(("categories", self.categories))
        return tuple(entries)


def customization_directories(
    configuration: ProductConfiguration | None = None,
) -> CustomizationDirectories:
    """Return the conventional customization directories beside the config root."""

    configuration = (
        configuration if configuration is not None else default_configuration()
    )
    base = configuration.root / CONVENTIONAL_DIRECTORY_NAME
    stages = _select_customization_directory(base / STAGES_DIRECTORY_NAME)
    stage_overlays = _select_customization_directory(
        base / STAGE_OVERLAYS_DIRECTORY_NAME
    )
    if stages is not None and stage_overlays is not None:
        raise ConfigurationError(
            f"{CONVENTIONAL_DIRECTORY_NAME}/{STAGES_DIRECTORY_NAME} and "
            f"{CONVENTIONAL_DIRECTORY_NAME}/{STAGE_OVERLAYS_DIRECTORY_NAME} "
            "cannot both be present; choose full replacement or additive overlays"
        )
    return CustomizationDirectories(
        stages=stages,
        stage_overlays=stage_overlays,
        categories=_select_customization_directory(base / CATEGORIES_DIRECTORY_NAME),
    )


def _select_customization_directory(path: Path) -> Path | None:
    label = f"{CONVENTIONAL_DIRECTORY_NAME}/{path.name}"
    if path.is_symlink():
        raise ConfigurationError(f"{label} must not be a symbolic link")
    if not path.exists():
        return None
    if not path.is_dir():
        raise ConfigurationError(f"{label} must be a directory")
    files = [
        entry for entry in sorted(path.iterdir()) if not entry.name.startswith(".")
    ]
    if not files:
        raise ConfigurationError(
            f"{label} is present but contains no configuration; remove the "
            "directory to use packaged defaults"
        )
    for entry in files:
        if entry.is_symlink() or not entry.is_file():
            raise ConfigurationError(f"{label}/{entry.name} must be a regular file")
        if entry.suffix != ".json":
            raise ConfigurationError(
                f"{label}/{entry.name} is not supported; only .json files are read"
            )
    return path


def render_route_options(
    resolved: ResolvedInference,
    *,
    explain: bool,
    configuration: ProductConfiguration | None = None,
) -> list[str]:
    """Show admitted reasoning and the sources of effective or discarded options."""
    lines: list[str] = []
    for name in LIMIT_FIELDS:
        selected = getattr(resolved.limits, name)
        if selected is None:
            if not explain:
                continue
            selected = {
                "max_output_tokens": "provider_default",
                "max_calls": "remaining run budget",
                "max_retries": "run retry policy",
                "context_output_reserve_tokens": "wire allowance or qualified provider maximum",
                "timeout_seconds": "transport default",
            }[name]
        source = resolved.limits.source(name) or "packaged policy"
        suffix = f" [{source}]" if explain else ""
        lines.append(f"  {name}: {selected}{suffix}")
    if explain:
        wire = resolved.limits.wire_output_tokens
        lines.append(f"  wire_output_tokens: {wire if wire is not None else 'omitted'}")
        if configuration is not None:
            budget = configuration.advanced.apply_review_budget(ResourceBudget())
            calls = resolved.limits.max_calls
            retries = resolved.limits.max_retries
            effective_calls = (
                min(calls, budget.max_provider_calls)
                if calls is not None
                else budget.max_provider_calls
            )
            lines.append(
                f"  effective_max_calls: {effective_calls} [within {budget.max_provider_calls} review calls]"
            )
            lines.append(
                f"  effective_max_retries: {budget.max_retry_attempts if retries is None else retries} [transport]"
            )
            lines.append(
                f"  output_corrections: {budget.primary_output_retry_limit if retries is None else min(retries, budget.primary_output_retry_limit)} [within the same stage and review allowances]"
            )
            lines.append(
                f"  review_deadline_seconds: {budget.timeout_ms / 1000:g} [whole review]"
            )
            lines.append(
                f"  response_bytes: {budget.max_output_bytes} [local per-response ceiling]"
            )
            lines.append(
                f"  total_output_bytes: {configuration.advanced.review_work.max_total_output_bytes} [review liability including uncertain calls]"
            )
    if resolved.reasoning is not None:
        lines.append(
            f"  reasoning: {resolved.reasoning}"
            f"{_render_provenance(resolved, 'reasoning', explain)}"
        )
    if resolved.reasoning_effort is not None:
        key = (
            "provider_options"
            if "provider_options" in resolved.provenance
            else "reasoning"
        )
        label = (
            "Ollama CLI think"
            if resolved.backend == "ollama-cli"
            else "OpenAI reasoning_effort"
        )
        lines.append(
            f"  {label}: {resolved.reasoning_effort}"
            f"{_render_provenance(resolved, key, explain)}"
        )
    if resolved.capability_profile is not None:
        lines.append(f"  capability profile: {resolved.capability_profile}")
        lines.append(
            f"  capability catalog sha256: {resolved.capability_catalog_digest}"
        )
    if explain and resolved.discarded_option_sources:
        for discarded in resolved.discarded_option_sources:
            lines.append(
                f"  discarded options bound to a different route [{discarded.detail}]"
            )
    return lines


def render_configuration(
    configuration: ProductConfiguration,
    resolved: ResolvedInference,
    *,
    explain: bool = True,
    customization: CustomizationDirectories | None = None,
) -> str:
    """Render the effective configuration, optionally with provenance."""

    customization = (
        customization
        if customization is not None
        else customization_directories(configuration)
    )
    lines = [
        f"configuration: {configuration.source or 'none (packaged defaults)'}"
        f" (schema {configuration.schema})",
        f"configuration root: {configuration.root}",
        f"api_request_limit: {configuration.api_request_limit} (caller requests per Actions run)",
        "decision: " + json.dumps(configuration.decision.to_dict(), sort_keys=True),
        "effective inference:",
    ]
    inference_rows = (
        ("backend", resolved.backend),
        ("model", resolved.model),
        ("base_url", resolved.base_url or "none"),
        ("allow_custom_endpoint", _render_value(resolved.allow_custom_endpoint)),
        (
            "credential reference",
            f"{resolved.credential_env or 'none'}"
            f"{' (present)' if resolved.credential_present else ' (absent)'}",
        ),
        (
            "execution",
            f"{resolved.runner_kind} runner, {resolved.inference_location} inference",
        ),
    )
    for label, value in inference_rows:
        lines.append(
            f"  {label}: {value}{_render_provenance(resolved, label, explain)}"
        )
    lines.extend(
        render_route_options(resolved, explain=explain, configuration=configuration)
    )
    if resolved.upstream_provider is not None:
        provenance = Provenance("packaged default", "documented routing policy")
        if configuration.advanced.routing.upstream_provider is not None:
            provenance = Provenance(
                "configuration file",
                f"{configuration.source} advanced.routing.upstream_provider",
            )
        lines.append(
            f"  routing upstream: {resolved.upstream_provider}"
            f"{_format_provenance(provenance, explain)}"
        )
    if resolved.timeout_seconds is not None:
        provenance = Provenance(
            "packaged default", f"packaged default for backend '{resolved.backend}'"
        )
        if resolved.limits.explicit("timeout_seconds"):
            provenance = Provenance(
                "operational setting", resolved.limits.source("timeout_seconds")
            )
        lines.append(
            f"  timeout: {resolved.timeout_seconds:g}s"
            f"{_format_provenance(provenance, explain)}"
        )
    lines.append("review:")
    lines.append(
        f"  quality: {configuration.review.quality}"
        f"{_yaml_provenance(configuration, 'review.quality', explain)}"
    )
    lines.append("github:")
    for field_name in GITHUB_FIELDS:
        value = getattr(configuration.github, field_name)
        lines.append(
            f"  {field_name}: {_render_value(value)}"
            f"{_yaml_provenance(configuration, f'github.{field_name}', explain)}"
        )
    advanced_rows = _advanced_rows(configuration)
    if advanced_rows:
        lines.append("advanced:")
        lines.extend(f"  {row}" for row in advanced_rows)
    else:
        lines.append("advanced: no overrides (all advanced capabilities are off)")
    if explain:
        lines.extend(_omitted_field_lines(configuration))
    for label, path in customization.selected():
        lines.append(f"customization: {label} from {path}")
    if not customization.selected():
        lines.append(
            f"customization: packaged defaults "
            f"({CONVENTIONAL_DIRECTORY_NAME}/{STAGES_DIRECTORY_NAME}, "
            f"{CONVENTIONAL_DIRECTORY_NAME}/{CATEGORIES_DIRECTORY_NAME} absent)"
        )
    return "\n".join(lines) + "\n"


def _render_provenance(resolved: ResolvedInference, label: str, explain: bool) -> str:
    if not explain:
        return ""
    field_name = {
        "credential reference": "credential_env",
        "execution": "runner_kind",
    }.get(label, label)
    provenance = resolved.provenance.get(field_name)
    return _format_provenance(provenance, explain)


def _format_provenance(provenance: Provenance | None, explain: bool) -> str:
    if not explain or provenance is None:
        return ""
    return f" [{provenance.detail}]"


def _render_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _yaml_provenance(
    configuration: ProductConfiguration, field_path: str, explain: bool
) -> str:
    if not explain:
        return ""
    if configuration.is_declared(field_path):
        return f" [{configuration.source} {field_path}]"
    return " [packaged default]"


def _advanced_rows(configuration: ProductConfiguration) -> list[str]:
    advanced = configuration.advanced
    rows: list[str] = []
    if advanced.endpoint.base_url is not None:
        rows.append(f"endpoint.base_url: {advanced.endpoint.base_url}")
    if advanced.endpoint.allow_custom_endpoint:
        rows.append("endpoint.allow_custom_endpoint: true")
    if advanced.endpoint.credential_env is not None:
        rows.append(f"endpoint.credential_env: {advanced.endpoint.credential_env}")
    if advanced.routing.upstream_provider is not None:
        rows.append(f"routing.upstream_provider: {advanced.routing.upstream_provider}")
    if configuration.is_declared("advanced.context.targeted_diff_evidence"):
        rows.append(
            f"context.targeted_diff_evidence: {_render_value(advanced.context.targeted_diff_evidence)}"
        )
    symbol_context = advanced.context.symbol_context
    if symbol_context.enabled or configuration.is_declared(
        "advanced.context.symbol_context.enabled"
    ):
        state = "true" if symbol_context.enabled else "false"
        rows.append(f"context.symbol_context.enabled: {state}")
    for path in symbol_context.allowed_paths:
        rows.append(f"context.symbol_context.allowed_paths: {path}")
    for field_path, value in (
        ("advanced.context.symbol_context.max_files", symbol_context.max_files),
        ("advanced.context.symbol_context.max_bytes", symbol_context.max_bytes),
        ("advanced.context.symbol_context.max_depth", symbol_context.max_depth),
    ):
        if configuration.is_declared(field_path):
            rows.append(f"{field_path.removeprefix('advanced.')}: {value}")
    supplemental = advanced.context.supplemental_documents
    if supplemental.version_only_action_updates != _DEFAULT_FIELD_VALUES[
        "advanced.context.supplemental_documents.version_only_action_updates"
    ] or configuration.is_declared(
        "advanced.context.supplemental_documents.version_only_action_updates"
    ):
        state = "true" if supplemental.version_only_action_updates else "false"
        rows.append(
            f"context.supplemental_documents.version_only_action_updates: {state}"
        )
    for path in supplemental.guidance_paths:
        rows.append(f"context.supplemental_documents.guidance_paths: {path}")
    if advanced.egress.allow_data_egress:
        rows.append("egress.allow_data_egress: true")
    if advanced.large_changes.orchestrate:
        rows.append("large_changes.orchestrate: true")
    if advanced.resources.timeout_seconds is not None:
        rows.append(
            f"resources.timeout_seconds: {advanced.resources.timeout_seconds:g}"
        )
    if advanced.resources.max_provider_calls is not None:
        rows.append(
            f"resources.max_provider_calls: {advanced.resources.max_provider_calls}"
        )
    if advanced.resources.provider_call_reserve or configuration.is_declared(
        "advanced.resources.provider_call_reserve"
    ):
        rows.append(
            f"resources.provider_call_reserve: {advanced.resources.provider_call_reserve}"
        )
    if advanced.resources.review_deadline_seconds is not None:
        rows.append(
            "resources.review_deadline_seconds: "
            f"{advanced.resources.review_deadline_seconds}"
        )
    for field_name in REVIEW_WORK_FIELDS:
        if configuration.is_declared(f"advanced.review_work.{field_name}"):
            rows.append(
                f"review_work.{field_name}: {getattr(advanced.review_work, field_name)}"
            )
    for rule in advanced.generated_mirrors:
        for path in rule.canonical_sources:
            rows.append(f"generated_mirrors.{rule.name}.canonical_sources: {path}")
        for path in rule.mirror_paths:
            rows.append(f"generated_mirrors.{rule.name}.mirror_paths: {path}")
        for path in rule.generator_sources:
            rows.append(f"generated_mirrors.{rule.name}.generator_sources: {path}")
        rows.append(
            f"generated_mirrors.{rule.name}.generator_command: "
            + " ".join(rule.generator_command)
        )
        rows.append(
            f"generated_mirrors.{rule.name}.timeout_seconds: {rule.timeout_seconds}"
        )
    return rows


_DEFAULT_FIELD_VALUES: Mapping[str, Any] = {
    "schema": SUPPORTED_SCHEMA_VERSION,
    "api_request_limit": DEFAULT_API_REQUEST_LIMIT,
    "inference.backend": "local-ollama",
    "inference.model": "packaged default for the selected backend",
    "review.quality": "current",
    "github.automatic_reviews": True,
    "github.writes": False,
    "github.reviews": "auto-approve",
    "github.mentions": True,
    "github.learning": "disabled",
    "github.artifacts": "none",
    "github.operation_entry": "enabled",
    "github.publication_inventory": "legacy",
    "advanced.endpoint.allow_custom_endpoint": False,
    "advanced.routing.upstream_provider": "not set",
    "advanced.context.symbol_context.enabled": False,
    "advanced.context.targeted_diff_evidence": True,
    "advanced.context.symbol_context.max_files": SYMBOL_CONTEXT_MAX_FILES_CEILING,
    "advanced.context.symbol_context.max_bytes": SYMBOL_CONTEXT_MAX_BYTES_CEILING,
    "advanced.context.symbol_context.max_depth": SYMBOL_CONTEXT_MAX_DEPTH_CEILING,
    "advanced.context.supplemental_documents.version_only_action_updates": True,
    "advanced.egress.allow_data_egress": False,
    "advanced.large_changes.orchestrate": False,
    "advanced.resources.timeout_seconds": ("packaged default for the selected backend"),
    "advanced.resources.max_provider_calls": DEFAULT_TOTAL_WORK_MAX_PROVIDER_CALLS,
    "advanced.resources.provider_call_reserve": 0,
    "advanced.resources.review_deadline_seconds": (
        DEFAULT_RESOURCE_BUDGET_TIMEOUT_MS // 1000
    ),
    "advanced.generated_mirrors": "none",
    **{
        f"advanced.review_work.{name}": getattr(ReviewWorkBudgets(), name)
        for name in REVIEW_WORK_FIELDS
    },
}


def _omitted_field_lines(configuration: ProductConfiguration) -> list[str]:
    lines = ["omitted fields and their sources:"]
    for field_path, default in _DEFAULT_FIELD_VALUES.items():
        if configuration.is_declared(field_path):
            continue
        lines.append(f"  {field_path}: {_render_value(default)} [packaged default]")
    if len(lines) == 1:
        lines.append("  none; every documented field is declared")
    return lines


__all__ = [
    "ADVANCED_FIELDS",
    "ARTIFACT_MODES",
    "OPERATION_ENTRY_MODES",
    "PUBLICATION_INVENTORIES",
    "AdvancedSection",
    "BACKEND_DEFAULTS",
    "BackendDefaults",
    "CATEGORIES_DIRECTORY_NAME",
    "CONVENTIONAL_DIRECTORY_NAME",
    "ConfigurationError",
    "ContextSection",
    "CustomizationDirectories",
    "DEFAULT_CONFIG_FILENAME",
    "EgressSection",
    "EndpointSection",
    "GENERATED_MIRROR_RULE_FIELDS",
    "GITHUB_FIELDS",
    "GeneratedMirrorRule",
    "GitHubSection",
    "InferenceSection",
    "LargeChangeSection",
    "LEARNING_MODES",
    "LegacySetupImport",
    "MAX_CONFIG_BYTES",
    "ProductConfiguration",
    "Provenance",
    "REVIEW_POLICIES",
    "REVIEW_QUALITIES",
    "ReviewSection",
    "ResolvedInference",
    "ResourceSection",
    "RoutingSection",
    "STAGES_DIRECTORY_NAME",
    "STAGE_OVERLAYS_DIRECTORY_NAME",
    "SUPPLEMENTAL_DOCUMENTS_FIELDS",
    "SUPPORTED_SCHEMA_VERSION",
    "SupplementalDocumentsSection",
    "SymbolContextSection",
    "backend_defaults",
    "customization_directories",
    "default_configuration",
    "documented_backend_names",
    "import_legacy_setup_configuration",
    "load_configuration",
    "parse_configuration_text",
    "render_configuration",
    "resolve_inference",
    "retired_environment_remedies",
    "retired_environment_settings",
]
