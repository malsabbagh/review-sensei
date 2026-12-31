"""Durable Sensei workspace v1 contract and standalone checkpoint projections.

Implements the ReviewSensei side of the frozen ManagerSensei #124 contract
(``1.0.0``, layout version ``1``) without importing peer packages or adding a
shared runtime dependency.

Authority rules (preserving ADR 0144 and local session semantics):
- In standalone mode, ``LocalSessionLedger`` remains the sole authoritative
  store.
- In hosted v6 mode, the PR-resident ledger and native coordinator remain the
  sole authoritative store; any workspace files or local SQLite sidecars are
  strictly rebuildable projections.
- Shared exports are bounded, redacted, content-addressed, and never grant
  approval, retry, or publication authority.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..configuration import load_configuration
from ..errors import ReviewInputError
from ..sanitization import sanitize_text

CONTRACT_VERSION = "1.0.0"
WORKSPACE_LAYOUT_VERSION = 1

MANAGER_124_COMMIT_PIN = "fd744603f5bd33a908d6cb90d45bb6ed5587f274"
MANAGER_124_FIXTURE_MANIFEST_SHA256 = (
    "5af54ac7cc1795439a9379892eb1add813ba78fc6784bcf37a017dd4b5ebb3dd"
)

SCHEMA_ROOT = "sensei.workspace.root/1.0"
SCHEMA_RUN_MANIFEST = "sensei.workspace.run-manifest/1.0"
SCHEMA_ARTIFACT_REF = "sensei.workspace.artifact-ref/1.0"
SCHEMA_CHECKPOINT = "sensei.workspace.checkpoint/1.0"
SCHEMA_EVENT = "sensei.workspace.event/1.0"
SCHEMA_CAPABILITIES = "sensei.workspace.capabilities/1.0"
SCHEMA_DERIVED_STATUS = "sensei.workspace.derived-status/1.0"
SCHEMA_DESIGN = "sensei.workspace.design/1.0"
SCHEMA_STORY = "sensei.workspace.story/1.0"
SCHEMA_TICKET = "sensei.workspace.ticket/1.0"
SCHEMA_FIXTURE_MANIFEST = "sensei.workspace.fixture-manifest/1.0"

WORKSPACE_ROOT_FILENAME = "workspace.v1.json"
RUN_MANIFEST_FILENAME = "manifest.json"
DERIVED_STATUS_FILENAME = "derived-status.json"
TIMELINE_MARKDOWN_FILENAME = "timeline.md"
EVENTS_JSONL_FILENAME = "events.jsonl"

PRODUCTS = ("manager-sensei", "code-sensei", "review-sensei", "qa-sensei")
PRODUCT_SET = frozenset(PRODUCTS)
PRODUCT_NAME = "review-sensei"

AUTHORITY_MODES = frozenset(
    {
        "native_authoritative",
        "adopted_native",
        "projected_from_remote",
        "read_only_replica",
    }
)
WRITER_ELIGIBILITIES = frozenset(
    {
        "eligible_native_owner",
        "inspect_only",
        "held_requires_reconcile",
    }
)
EXECUTION_STATES = frozenset(
    {
        "not_started",
        "running",
        "completed",
        "failed",
        "cancelled",
        "unknown",
    }
)
EFFECT_CERTAINTIES = frozenset(
    {
        "not_requested",
        "not_sent",
        "pending",
        "confirmed",
        "unknown",
    }
)
ACKNOWLEDGMENT_STATES = frozenset(
    {
        "not_started",
        "intent_committed",
        "dispatched_unacknowledged",
        "receipt_staged",
        "acknowledged",
        "not_sent",
        "unknown",
        "superseded",
    }
)
NEXT_SAFE_ACTIONS = frozenset(
    {
        "inspect",
        "reconcile",
        "resume",
        "replay",
        "hold",
        "unsupported",
    }
)
FRESHNESS_MODES = frozenset(
    {
        "fresh_readback",
        "last_seen_export",
        "offline_archive",
    }
)
STORAGE_BACKEND_KINDS = frozenset(
    {
        "local_private_fs",
        "hosted_durable_private",
        "unavailable",
    }
)
FORBIDDEN_AUTHORITATIVE_BACKENDS = frozenset(
    {
        "actions_cache",
        "shared_network_sqlite",
        "ephemeral_tmp",
    }
)
NATIVE_STORE_KINDS = frozenset(
    {
        "sqlite_v2",
        "sqlite_v1",
        "sqlite_private",
        "frozen_bundle",
        "remote_pr_ledger",
        "planner_draft",
    }
)
ARTIFACT_CLASSIFICATIONS = frozenset(
    {
        "redacted_export",
        "immutable_snapshot",
        "native_receipt_export",
        "evidence_bundle_ref",
        "derived_view",
    }
)
CAPABILITY_LEVELS = frozenset({"supported", "unsupported", "conditional"})
PRESENCE_STATES = frozenset(
    {"present", "absent", "stale", "corrupt", "incompatible_version"}
)
SNAPSHOT_SCHEMAS = frozenset({SCHEMA_DESIGN, SCHEMA_STORY, SCHEMA_TICKET})
RUN_SUBDIRS = (
    "design",
    "stories",
    "tickets",
    "checkpoints",
    "artifacts",
    "events",
    "status",
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
WORKSPACE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
RUN_NAMESPACE_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}--[0-9a-f]{12}$")
SANITIZE_RUN_RE = re.compile(r"[^A-Za-z0-9._-]+")
MEDIA_TYPE_RE = re.compile(
    r"^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$",
    re.IGNORECASE,
)
RELATIVE_ARTIFACT_RE = re.compile(r"^artifacts/sha256/([0-9a-f]{64})$")

_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{20,}"),
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)^(?:api_key|access_token|refresh_token|private_key|"
    r"client_secret|password|authorization|raw_prompt)$"
)

_MAX_JSON_BYTES = 16 * 1024 * 1024
_MAX_EXPORT_REASON_LEN = 512

UNSUPPORTED_REVIEW_LANES = (
    "local_sqlite_as_hosted_authority",
    "actions_cache_as_hosted_authority",
    "mid_provider_call_resume",
    "cross_head_approval_reuse",
    "read_only_replica_writer_resume",
    "sibling_finding_coarse_resolution",
)


class WorkspaceContractError(ReviewInputError):
    """Fail-closed error carrying a normative Manager #124 error code."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message, diagnostic=code)


def _require(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise WorkspaceContractError(code, message)


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize a JSON document deterministically (UTF-8, sorted keys)."""
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class NativeEvidenceBinding:
    """Private checkpoint commitments. These are not shared workspace v1 fields."""

    grant_digest: str
    scope_digest: str
    policy_digest: str
    snapshot_digest: str
    selection_digest: str
    revisions_digest: str
    request_digest: str
    role: str = "review"
    schema: str = "review-sensei.private-evidence-binding/1"

    def __post_init__(self) -> None:
        _require(
            self.role == "review"
            and self.schema == "review-sensei.private-evidence-binding/1"
            and all(
                isinstance(value, str) and HEX64_RE.fullmatch(value)
                for field, value in asdict(self).items()
                if field.endswith("_digest")
            ),
            "transport_checkpoint_invalid",
            "Invalid native evidence binding.",
        )

    def canonical(self) -> bytes:
        return canonical_json_bytes(asdict(self))

    @property
    def digest(self) -> str:
        return sha256_hex(self.canonical())


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(value: str) -> datetime:
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def redact_bounded_text(value: str, *, max_len: int = _MAX_EXPORT_REASON_LEN) -> str:
    """Sanitize and bound exported summary/reason strings."""
    cleaned, _ = sanitize_text(value, surface="evidence_followup")
    for pat in _SECRET_PATTERNS:
        cleaned = pat.sub("[REDACTED]", cleaned)
    cleaned = cleaned.replace("\x00", "")
    return cleaned[:max_len]


def _check_closed(
    doc: Any, required: set[str], optional: set[str], where: str
) -> dict[str, Any]:
    _require(
        type(doc) is dict,
        "invalid_workspace_contract",
        f"{where} must be a JSON object.",
    )
    missing = required - set(doc.keys())
    _require(
        not missing,
        "invalid_workspace_contract",
        f"{where} missing required field(s): {', '.join(sorted(missing))}.",
    )
    extra = set(doc.keys()) - (required | optional)
    _require(
        not extra,
        "invalid_workspace_contract",
        f"{where} contains unexpected field(s): {', '.join(sorted(extra))}.",
    )
    return doc


def _require_hex64(
    value: Any, where: str, code: str = "invalid_workspace_contract"
) -> str:
    _require(
        type(value) is str and bool(HEX64_RE.fullmatch(value)),
        code,
        f"{where} must be 64 lowercase hex characters.",
    )
    return str(value)


def _require_nonempty_str(
    value: Any,
    where: str,
    *,
    max_len: int = 256,
    code: str = "invalid_workspace_contract",
) -> str:
    _require(
        type(value) is str and 1 <= len(value) <= max_len and bool(value.strip()),
        code,
        f"{where} must be a nonempty string (<= {max_len}).",
    )
    _require(
        "\x00" not in value,
        code,
        f"{where} must not contain NUL bytes.",
    )
    return str(value)


def _require_bounded_str(value: Any, where: str, *, max_len: int = 512) -> str:
    _require(
        type(value) is str and len(value) <= max_len and "\x00" not in value,
        "invalid_workspace_contract",
        f"{where} must be a string (<= {max_len}).",
    )
    return str(value)


def _require_int_ge(value: Any, minimum: int, where: str) -> int:
    _require(
        type(value) is int and value >= minimum,
        "invalid_workspace_contract",
        f"{where} must be an integer >= {minimum}.",
    )
    return int(value)


def _scan_no_secrets(value: Any, where: str) -> None:
    if isinstance(value, str):
        for pat in _SECRET_PATTERNS:
            if pat.search(value):
                raise WorkspaceContractError(
                    "secret_leak_detected",
                    f"Potential secret material detected in {where}.",
                )
    elif isinstance(value, dict):
        for key, item in value.items():
            if (
                isinstance(key, str)
                and _SENSITIVE_KEY_RE.fullmatch(key)
                and item not in (None, "", False)
            ):
                raise WorkspaceContractError(
                    "secret_leak_detected",
                    f"Forbidden sensitive field '{key}' in {where}.",
                )
            _scan_no_secrets(item, f"{where}.{key}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _scan_no_secrets(item, f"{where}[{idx}]")


def _require_regular_non_symlink(
    path: Path, *, allow_missing: bool = False, expect_dir: bool = False
) -> os.stat_result | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if allow_missing:
            return None
        raise WorkspaceContractError(
            "invalid_workspace_root", f"Path does not exist: {path}."
        ) from None
    _require(
        not stat.S_ISLNK(st.st_mode),
        "unsafe_workspace_path",
        f"Symlink path is refused: {path}.",
    )
    if expect_dir:
        _require(
            stat.S_ISDIR(st.st_mode),
            "unsafe_workspace_path",
            f"Expected directory path: {path}.",
        )
    else:
        _require(
            stat.S_ISREG(st.st_mode),
            "unsafe_workspace_path",
            f"Expected regular file path: {path}.",
        )
    return st


def _load_json_no_symlink(path: Path, *, max_bytes: int = _MAX_JSON_BYTES) -> Any:
    st = _require_regular_non_symlink(path, allow_missing=False, expect_dir=False)
    assert st is not None
    _require(
        st.st_size <= max_bytes,
        "invalid_workspace_contract",
        f"File exceeds byte limit: {path.name}.",
    )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        raise WorkspaceContractError(
            "unsafe_workspace_path", f"Cannot safely read {path.name}."
        ) from exc
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkspaceContractError(
            "invalid_workspace_contract", f"Invalid JSON in {path.name}."
        ) from exc


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    if path.exists() or path.is_symlink():
        _require_regular_non_symlink(path, allow_missing=False, expect_dir=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _check_schema_version(doc: Any, expected: str, where: str) -> None:
    _require(
        type(doc) is dict,
        "invalid_workspace_contract",
        f"{where} must be a JSON object.",
    )
    schema = doc.get("schema")
    _require(
        type(schema) is str and schema == expected,
        "unsupported_schema_version",
        f"{where} schema {schema!r} is unsupported; expected {expected!r}.",
    )


def _check_storage_backend(backend: Any, where: str) -> dict[str, Any]:
    checked = _check_closed(
        backend,
        {
            "kind",
            "durable_across_job_loss",
            "single_writer_fenced",
            "authoritative_eligible",
        },
        {"backend_ref"},
        where,
    )
    kind = checked["kind"]
    if kind in FORBIDDEN_AUTHORITATIVE_BACKENDS:
        raise WorkspaceContractError(
            "unsupported_storage_backend",
            f"{where}.kind {kind!r} is forbidden as a Sensei durable workspace backend.",
        )
    _require(
        kind in STORAGE_BACKEND_KINDS,
        "unsupported_storage_backend",
        f"{where}.kind {kind!r} is unsupported.",
    )
    for flag in (
        "durable_across_job_loss",
        "single_writer_fenced",
        "authoritative_eligible",
    ):
        _require(
            type(checked[flag]) is bool,
            "invalid_workspace_contract",
            f"{where}.{flag} must be boolean.",
        )
    if "backend_ref" in checked and checked["backend_ref"] is not None:
        _require_nonempty_str(
            checked["backend_ref"], f"{where}.backend_ref", max_len=256
        )
    if kind == "unavailable":
        _require(
            checked["authoritative_eligible"] is False
            and checked["durable_across_job_loss"] is False,
            "unsupported_storage_backend",
            f"{where}: unavailable backend cannot be authoritative_eligible or durable_across_job_loss.",
        )
    if kind == "hosted_durable_private" and checked["authoritative_eligible"]:
        _require(
            checked["durable_across_job_loss"] and checked["single_writer_fenced"],
            "unsupported_storage_backend",
            f"{where}: authoritative hosted backend must be durable_across_job_loss and single_writer_fenced.",
        )
    return checked


def _check_freshness(freshness: Any, where: str) -> dict[str, Any]:
    checked = _check_closed(freshness, {"mode", "observed_at"}, set(), where)
    _require(
        checked["mode"] in FRESHNESS_MODES,
        "invalid_workspace_contract",
        f"{where}.mode is invalid.",
    )
    _require_nonempty_str(checked["observed_at"], f"{where}.observed_at", max_len=64)
    return checked


def _check_root_value(raw: Any, source: str) -> str:
    _require(
        type(raw) is str,
        "invalid_workspace_root",
        f"Workspace root from {source} must be a string.",
    )
    _require(
        "\x00" not in raw and bool(raw.strip()),
        "invalid_workspace_root",
        f"Workspace root from {source} must be nonempty and contain no NUL bytes.",
    )
    return str(raw)


def _validate_resolved_root_path(path: Path) -> Path:
    if path.exists() or path.is_symlink():
        _require_regular_non_symlink(path, allow_missing=False, expect_dir=True)
    return path.resolve(strict=False)


def _load_config_workspace_root(config_path: Path) -> Any:
    """Load optional ``workspace.root`` from JSON config or ``.reviewsensei.yml``."""
    if config_path.suffix.lower() == ".json":
        loaded = _load_json_no_symlink(config_path)
        _require(
            type(loaded) is dict,
            "invalid_workspace_root",
            "Project config must be a JSON object.",
        )
        return loaded
    cfg = load_configuration(config_path)
    if cfg.workspace.root is not None:
        return {"workspace": {"root": cfg.workspace.root}}
    return {}


def resolve_sensei_root(
    *,
    cli_sensei_dir: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    config_path: str | Path | None = None,
    config_data: Mapping[str, Any] | None = None,
    explicit_roots: Sequence[str | Path] | None = None,
    check_filesystem: bool = True,
) -> dict[str, Any]:
    """Resolve the opt-in Sensei workspace root following normative precedence.

    Precedence:
      1. ``--sensei-dir PATH`` (conflicting repeated values fail closed)
      2. ``SENSEI_DIR`` (explicit empty/whitespace fails closed)
      3. Project config ``workspace.root`` (relative paths anchor to config dir)
      4. Unset (``configured: False, source: "unset"``)
    """
    env_map = os.environ if env is None else env

    cli_candidates: list[str] = []
    if explicit_roots is not None:
        for val in explicit_roots:
            raw_item = str(val) if isinstance(val, Path) else val
            cli_candidates.append(_check_root_value(raw_item, "--sensei-dir"))
    if cli_sensei_dir is not None:
        raw_cli = (
            str(cli_sensei_dir) if isinstance(cli_sensei_dir, Path) else cli_sensei_dir
        )
        cli_candidates.append(_check_root_value(raw_cli, "--sensei-dir"))

    if cli_candidates:
        normalized = [
            os.path.normpath(os.path.abspath(os.path.expanduser(c)))
            for c in cli_candidates
        ]
        if len(set(normalized)) > 1:
            raise WorkspaceContractError(
                "conflicting_workspace_root",
                "Conflicting explicit --sensei-dir values were provided.",
            )
        raw_path = Path(os.path.expanduser(cli_candidates[0]))
        candidate = raw_path if raw_path.is_absolute() else (Path.cwd() / raw_path)
        resolved = (
            _validate_resolved_root_path(candidate)
            if check_filesystem
            else Path(os.path.normpath(str(candidate)))
        )
        return {
            "configured": True,
            "root": str(resolved),
            "source": "cli",
            "config_anchor": None,
        }

    if "SENSEI_DIR" in env_map:
        raw_env = env_map.get("SENSEI_DIR")
        checked = _check_root_value(raw_env, "SENSEI_DIR")
        raw_path = Path(os.path.expanduser(checked))
        candidate = raw_path if raw_path.is_absolute() else (Path.cwd() / raw_path)
        resolved = (
            _validate_resolved_root_path(candidate)
            if check_filesystem
            else Path(os.path.normpath(str(candidate)))
        )
        return {
            "configured": True,
            "root": str(resolved),
            "source": "env",
            "config_anchor": None,
        }

    cfg_obj: Mapping[str, Any] | None = config_data
    cfg_anchor: Path | None = None
    if config_path is not None:
        cfg_file = Path(config_path)
        cfg_anchor = cfg_file.parent.resolve(strict=False)
        if cfg_obj is None:
            loaded = _load_config_workspace_root(cfg_file)
            cfg_obj = loaded

    if cfg_obj is not None:
        workspace_section = cfg_obj.get("workspace")
        if workspace_section is not None:
            _require(
                type(workspace_section) is dict,
                "invalid_workspace_root",
                "Config field 'workspace' must be an object.",
            )
            if "root" in workspace_section and workspace_section["root"] is not None:
                checked = _check_root_value(
                    workspace_section["root"], "config.workspace.root"
                )
                raw_path = Path(os.path.expanduser(checked))
                if not raw_path.is_absolute():
                    _require(
                        cfg_anchor is not None,
                        "invalid_workspace_root",
                        "Relative config workspace.root requires config_path anchor.",
                    )
                    assert cfg_anchor is not None
                    candidate = cfg_anchor / raw_path
                else:
                    candidate = raw_path
                resolved = (
                    _validate_resolved_root_path(candidate)
                    if check_filesystem
                    else Path(os.path.normpath(str(candidate)))
                )
                return {
                    "configured": True,
                    "root": str(resolved),
                    "source": "config",
                    "config_anchor": str(cfg_anchor)
                    if cfg_anchor is not None
                    else None,
                }

    return {
        "configured": False,
        "root": None,
        "source": "unset",
        "config_anchor": str(cfg_anchor) if cfg_anchor is not None else None,
    }


def validate_run_namespace(namespace: Any) -> str:
    _require(
        type(namespace) is str,
        "invalid_run_namespace",
        "run_namespace must be a string.",
    )
    _require(
        "\x00" not in namespace
        and "/" not in namespace
        and "\\" not in namespace
        and ".." not in namespace,
        "invalid_run_namespace",
        "run_namespace contains forbidden path characters.",
    )
    _require(
        not namespace.startswith("."),
        "invalid_run_namespace",
        "run_namespace must not start with '.'.",
    )
    _require(
        bool(RUN_NAMESPACE_RE.fullmatch(namespace)),
        "invalid_run_namespace",
        f"run_namespace {namespace!r} does not match normative pattern.",
    )
    return str(namespace)


def derive_run_namespace(
    native_run_id: str,
    repository_id: str,
    *,
    explicit_namespace: str | None = None,
) -> str:
    """Derive a collision-free namespace bound to ``(repository_id, native_run_id)``."""
    rid = _require_nonempty_str(
        native_run_id, "native_run_id", max_len=128, code="invalid_run_namespace"
    )
    repo = _require_nonempty_str(
        repository_id, "repository_id", max_len=256, code="invalid_run_namespace"
    )
    digest12 = hashlib.sha256(f"{repo}\0{rid}".encode("utf-8")).hexdigest()[:12]
    if explicit_namespace is not None:
        ns = validate_run_namespace(explicit_namespace)
        _require(
            ns.endswith(f"--{digest12}"),
            "run_namespace_collision",
            f"Explicit run_namespace {ns!r} hash suffix does not match ({repo!r}, {rid!r}).",
        )
        return ns
    prefix = SANITIZE_RUN_RE.sub("-", rid).strip("._-")
    if not prefix:
        prefix = "run"
    prefix = prefix[:48].rstrip("._-") or "run"
    return validate_run_namespace(f"{prefix}--{digest12}")


def run_directory(sensei_root: str | Path, product: str, run_namespace: str) -> Path:
    _require(
        product in PRODUCT_SET,
        "invalid_workspace_contract",
        f"Unknown product {product!r}.",
    )
    ns = validate_run_namespace(run_namespace)
    return Path(sensei_root) / product / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs" / ns


def compute_subject_ref(
    *,
    repository: str,
    pull_request: int,
    base_sha: str | None,
    head_sha: str,
) -> str:
    """Compute a deterministic 64-hex subject digest for one PR/head binding."""
    return sha256_hex(
        canonical_json_bytes(
            {
                "base_sha": (base_sha or "").strip().lower() or None,
                "head_sha": head_sha.strip().lower(),
                "pull_request": pull_request,
                "repository": repository.strip(),
            }
        )
    )


def default_storage_backend() -> dict[str, Any]:
    return {
        "kind": "local_private_fs",
        "durable_across_job_loss": False,
        "single_writer_fenced": True,
        "authoritative_eligible": True,
        "backend_ref": "local:private-dir",
    }


def validate_workspace_root_manifest(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_ROOT, "workspace_root")
    checked = _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "layout_version",
            "workspace_id",
            "created_at",
            "authority_model",
            "storage_backend",
            "privacy_policy",
            "retention_policy",
        },
        set(),
        "workspace_root",
    )
    _require(
        checked["contract_version"] == CONTRACT_VERSION,
        "unsupported_schema_version",
        f"Unsupported contract_version {checked['contract_version']!r}.",
    )
    _require(
        type(checked["layout_version"]) is int
        and checked["layout_version"] == WORKSPACE_LAYOUT_VERSION,
        "unsupported_layout_version",
        f"Unsupported layout_version {checked['layout_version']!r}; expected {WORKSPACE_LAYOUT_VERSION}.",
    )
    _require(
        type(checked["workspace_id"]) is str
        and bool(WORKSPACE_ID_RE.fullmatch(checked["workspace_id"])),
        "invalid_workspace_contract",
        "Invalid workspace_id.",
    )
    _require_nonempty_str(
        checked["created_at"], "workspace_root.created_at", max_len=64
    )
    _require(
        checked["authority_model"] == "per_product_native_owner",
        "invalid_workspace_contract",
        "authority_model must be 'per_product_native_owner'.",
    )
    _check_storage_backend(checked["storage_backend"], "workspace_root.storage_backend")
    priv = _check_closed(
        checked["privacy_policy"],
        {
            "shared_exports_redacted",
            "forbid_secrets",
            "forbid_raw_prompts",
            "allow_private_logs",
        },
        set(),
        "workspace_root.privacy_policy",
    )
    _require(
        priv["shared_exports_redacted"] is True
        and priv["forbid_secrets"] is True
        and priv["forbid_raw_prompts"] is True
        and priv["allow_private_logs"] is False,
        "invalid_workspace_contract",
        "privacy_policy violates normative redaction rules.",
    )
    ret = _check_closed(
        checked["retention_policy"],
        {
            "keep_all_originals",
            "retain_unknown_effects",
            "retain_pending_operations",
            "retain_allowances",
            "min_retention_days",
        },
        set(),
        "workspace_root.retention_policy",
    )
    _require(
        ret["keep_all_originals"] is True
        and ret["retain_unknown_effects"] is True
        and ret["retain_pending_operations"] is True
        and ret["retain_allowances"] is True,
        "invalid_workspace_contract",
        "retention_policy must preserve originals, unknown effects, pending ops, and allowances.",
    )
    _require_int_ge(
        ret["min_retention_days"],
        1,
        "workspace_root.retention_policy.min_retention_days",
    )
    _scan_no_secrets(checked, "workspace_root")
    return checked


def validate_artifact_ref(
    doc: Any,
    *,
    run_dir: str | Path | None = None,
    verify_bytes: bool = False,
) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_ARTIFACT_REF, "artifact_ref")
    checked = _check_closed(
        doc,
        {
            "schema",
            "sha256",
            "bytes",
            "media_type",
            "relative_path",
            "kind",
            "producer",
            "producer_run_id",
            "schema_version",
            "subject_ref",
            "classification",
            "provenance",
            "contains_secrets",
            "contains_raw_prompt",
        },
        set(),
        "artifact_ref",
    )
    digest = _require_hex64(checked["sha256"], "artifact_ref.sha256")
    size = _require_int_ge(checked["bytes"], 0, "artifact_ref.bytes")
    media_type = _require_nonempty_str(
        checked["media_type"], "artifact_ref.media_type", max_len=128
    )
    _require(
        bool(MEDIA_TYPE_RE.fullmatch(media_type)),
        "artifact_media_type_mismatch",
        f"Invalid media_type {media_type!r}.",
    )
    rel = _require_nonempty_str(
        checked["relative_path"], "artifact_ref.relative_path", max_len=128
    )
    match = RELATIVE_ARTIFACT_RE.fullmatch(rel)
    _require(
        match is not None and match.group(1) == digest,
        "invalid_workspace_contract",
        "artifact_ref.relative_path must be artifacts/sha256/<sha256>.",
    )
    _require_nonempty_str(checked["kind"], "artifact_ref.kind", max_len=64)
    _require(
        checked["producer"] in PRODUCT_SET,
        "invalid_workspace_contract",
        f"Invalid producer {checked['producer']!r}.",
    )
    _require_nonempty_str(
        checked["producer_run_id"], "artifact_ref.producer_run_id", max_len=128
    )
    _require_nonempty_str(
        checked["schema_version"], "artifact_ref.schema_version", max_len=128
    )
    _require_hex64(checked["subject_ref"], "artifact_ref.subject_ref")
    _require(
        checked["classification"] in ARTIFACT_CLASSIFICATIONS,
        "invalid_workspace_contract",
        f"Invalid classification {checked['classification']!r}.",
    )
    _require_nonempty_str(checked["provenance"], "artifact_ref.provenance", max_len=128)
    _require(
        checked["contains_secrets"] is False,
        "secret_leak_detected",
        "artifact_ref.contains_secrets must be false.",
    )
    _require(
        checked["contains_raw_prompt"] is False,
        "secret_leak_detected",
        "artifact_ref.contains_raw_prompt must be false.",
    )
    _scan_no_secrets(checked, "artifact_ref")

    if verify_bytes:
        _require(
            run_dir is not None,
            "artifact_missing",
            "run_dir is required when verify_bytes=True.",
        )
        assert run_dir is not None
        blob_path = Path(run_dir) / rel
        if not blob_path.exists() and not blob_path.is_symlink():
            raise WorkspaceContractError(
                "artifact_missing", f"Artifact blob missing: {rel}."
            )
        _require_regular_non_symlink(blob_path, allow_missing=False, expect_dir=False)
        raw = blob_path.read_bytes()
        _require(
            len(raw) == size,
            "artifact_size_mismatch",
            f"Artifact size mismatch for {digest}: expected {size}, got {len(raw)}.",
        )
        actual_sha = sha256_hex(raw)
        _require(
            actual_sha == digest,
            "artifact_digest_mismatch",
            f"Artifact SHA-256 mismatch: expected {digest}, got {actual_sha}.",
        )
        if media_type.lower() == "application/json":
            try:
                json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise WorkspaceContractError(
                    "artifact_media_type_mismatch",
                    f"Artifact declared application/json is not valid JSON: {digest}.",
                ) from exc
    return checked


def validate_run_manifest(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_RUN_MANIFEST, "run_manifest")
    checked = _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "layout_version",
            "workspace_id",
            "product",
            "repository_id",
            "native_run_id",
            "run_namespace",
            "subject_ref",
            "admitted_revision",
            "authority_mode",
            "writer_eligibility",
            "freshness",
            "storage_backend",
            "native_store",
            "schema_versions",
            "created_at",
            "updated_at",
            "record_authority",
            "contains_secrets",
            "contains_raw_prompt",
        },
        {"story_id", "initiative_id", "ticket_refs"},
        "run_manifest",
    )
    _require(
        checked["contract_version"] == CONTRACT_VERSION,
        "unsupported_schema_version",
        f"Unsupported contract_version {checked['contract_version']!r}.",
    )
    _require(
        type(checked["layout_version"]) is int
        and checked["layout_version"] == WORKSPACE_LAYOUT_VERSION,
        "unsupported_layout_version",
        f"Unsupported layout_version {checked['layout_version']!r}.",
    )
    _require(
        type(checked["workspace_id"]) is str
        and bool(WORKSPACE_ID_RE.fullmatch(checked["workspace_id"])),
        "invalid_workspace_contract",
        "Invalid workspace_id.",
    )
    _require(
        checked["product"] in PRODUCT_SET,
        "invalid_workspace_contract",
        f"Invalid product {checked['product']!r}.",
    )
    repo_id = _require_nonempty_str(
        checked["repository_id"], "run_manifest.repository_id", max_len=256
    )
    run_id = _require_nonempty_str(
        checked["native_run_id"], "run_manifest.native_run_id", max_len=128
    )
    ns = validate_run_namespace(checked["run_namespace"])
    expected_suffix = hashlib.sha256(
        f"{repo_id}\0{run_id}".encode("utf-8")
    ).hexdigest()[:12]
    _require(
        ns.endswith(f"--{expected_suffix}"),
        "run_namespace_collision",
        "run_namespace does not bind repository_id and native_run_id.",
    )
    _require_hex64(checked["subject_ref"], "run_manifest.subject_ref")
    _require_int_ge(checked["admitted_revision"], 0, "run_manifest.admitted_revision")
    _require(
        checked["authority_mode"] in AUTHORITY_MODES,
        "invalid_workspace_contract",
        "Invalid authority_mode.",
    )
    _require(
        checked["writer_eligibility"] in WRITER_ELIGIBILITIES,
        "invalid_workspace_contract",
        "Invalid writer_eligibility.",
    )
    if checked["authority_mode"] == "read_only_replica":
        _require(
            checked["writer_eligibility"] != "eligible_native_owner",
            "readonly_copy_cannot_write",
            "A read_only_replica cannot claim eligible_native_owner writer_eligibility.",
        )
    _check_freshness(checked["freshness"], "run_manifest.freshness")
    backend = _check_storage_backend(
        checked["storage_backend"], "run_manifest.storage_backend"
    )
    if backend["kind"] == "unavailable" or not backend["authoritative_eligible"]:
        _require(
            checked["writer_eligibility"] != "eligible_native_owner",
            "unsupported_storage_backend",
            "Unavailable or non-authoritative storage backend cannot be eligible_native_owner.",
        )
    ns_store = _check_closed(
        checked["native_store"],
        {"kind", "locator", "native_schema_version", "identity_sha256"},
        {"inode", "device", "adopted_from"},
        "run_manifest.native_store",
    )
    _require(
        ns_store["kind"] in NATIVE_STORE_KINDS,
        "invalid_workspace_contract",
        "Invalid native_store.kind.",
    )
    _require_nonempty_str(
        ns_store["locator"], "run_manifest.native_store.locator", max_len=512
    )
    _require_nonempty_str(
        ns_store["native_schema_version"],
        "run_manifest.native_store.native_schema_version",
        max_len=128,
    )
    _require_hex64(
        ns_store["identity_sha256"], "run_manifest.native_store.identity_sha256"
    )
    for int_opt in ("inode", "device"):
        if int_opt in ns_store and ns_store[int_opt] is not None:
            _require_int_ge(
                ns_store[int_opt], 0, f"run_manifest.native_store.{int_opt}"
            )
    sv = _check_closed(
        checked["schema_versions"],
        {"checkpoint", "event", "artifact_ref"},
        {"native_receipt"},
        "run_manifest.schema_versions",
    )
    _require(
        sv["checkpoint"] == SCHEMA_CHECKPOINT,
        "unsupported_schema_version",
        "Unsupported checkpoint schema version.",
    )
    _require(
        sv["event"] == SCHEMA_EVENT,
        "unsupported_schema_version",
        "Unsupported event schema version.",
    )
    _require(
        sv["artifact_ref"] == SCHEMA_ARTIFACT_REF,
        "unsupported_schema_version",
        "Unsupported artifact_ref schema version.",
    )
    if "story_id" in checked and checked["story_id"] is not None:
        _require_nonempty_str(checked["story_id"], "run_manifest.story_id", max_len=128)
    if "initiative_id" in checked and checked["initiative_id"] is not None:
        _require_nonempty_str(
            checked["initiative_id"], "run_manifest.initiative_id", max_len=128
        )
    if "ticket_refs" in checked:
        _require(
            type(checked["ticket_refs"]) is list,
            "invalid_workspace_contract",
            "run_manifest.ticket_refs must be a list.",
        )
        for idx, ticket in enumerate(checked["ticket_refs"]):
            _require_nonempty_str(
                ticket, f"run_manifest.ticket_refs[{idx}]", max_len=128
            )
    _require_nonempty_str(checked["created_at"], "run_manifest.created_at", max_len=64)
    _require_nonempty_str(checked["updated_at"], "run_manifest.updated_at", max_len=64)
    _require(
        checked["record_authority"] == "immutable_export",
        "authority_escalation_refused",
        "run_manifest.record_authority must be 'immutable_export'.",
    )
    _require(
        checked["contains_secrets"] is False
        and checked["contains_raw_prompt"] is False,
        "secret_leak_detected",
        "run_manifest must not contain secrets or raw prompts.",
    )
    _scan_no_secrets(checked, "run_manifest")
    return checked


def validate_checkpoint(
    doc: Any,
    *,
    run_dir: str | Path | None = None,
    verify_bytes: bool = False,
) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_CHECKPOINT, "checkpoint")
    checked = _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "workspace_id",
            "product",
            "repository_id",
            "run_id",
            "run_namespace",
            "stage_id",
            "revision",
            "subject_ref",
            "input_refs",
            "output_refs",
            "native_operation_id",
            "native_sequence",
            "correlation_id",
            "execution_state",
            "effect_certainty",
            "acknowledgment_state",
            "next_safe_action",
            "authority_mode",
            "writer_eligibility",
            "freshness",
            "record_authority",
            "redacted_reason",
            "contains_secrets",
            "contains_raw_prompt",
            "recorded_at",
        },
        {"story_id"},
        "checkpoint",
    )
    _require(
        checked["contract_version"] == CONTRACT_VERSION,
        "unsupported_schema_version",
        f"Unsupported contract_version {checked['contract_version']!r}.",
    )
    _require(
        type(checked["workspace_id"]) is str
        and bool(WORKSPACE_ID_RE.fullmatch(checked["workspace_id"])),
        "invalid_workspace_contract",
        "Invalid workspace_id.",
    )
    _require(
        checked["product"] in PRODUCT_SET,
        "invalid_workspace_contract",
        f"Invalid product {checked['product']!r}.",
    )
    repo_id = _require_nonempty_str(
        checked["repository_id"], "checkpoint.repository_id", max_len=256
    )
    run_id = _require_nonempty_str(checked["run_id"], "checkpoint.run_id", max_len=128)
    ns = validate_run_namespace(checked["run_namespace"])
    expected_suffix = hashlib.sha256(
        f"{repo_id}\0{run_id}".encode("utf-8")
    ).hexdigest()[:12]
    _require(
        ns.endswith(f"--{expected_suffix}"),
        "run_namespace_collision",
        "checkpoint.run_namespace does not bind repository_id and run_id.",
    )
    _require_nonempty_str(checked["stage_id"], "checkpoint.stage_id", max_len=128)
    if "story_id" in checked and checked["story_id"] is not None:
        _require_nonempty_str(checked["story_id"], "checkpoint.story_id", max_len=128)
    _require_int_ge(checked["revision"], 0, "checkpoint.revision")
    _require_hex64(checked["subject_ref"], "checkpoint.subject_ref")
    for list_key in ("input_refs", "output_refs"):
        _require(
            type(checked[list_key]) is list,
            "invalid_workspace_contract",
            f"checkpoint.{list_key} must be a list.",
        )
        for ref in checked[list_key]:
            validate_artifact_ref(ref, run_dir=run_dir, verify_bytes=verify_bytes)
    if checked["native_operation_id"] is not None:
        _require_nonempty_str(
            checked["native_operation_id"],
            "checkpoint.native_operation_id",
            max_len=128,
        )
    _require_int_ge(checked["native_sequence"], 0, "checkpoint.native_sequence")
    _require_nonempty_str(
        checked["correlation_id"], "checkpoint.correlation_id", max_len=128
    )
    _require(
        checked["execution_state"] in EXECUTION_STATES,
        "invalid_workspace_contract",
        "Invalid execution_state.",
    )
    _require(
        checked["effect_certainty"] in EFFECT_CERTAINTIES,
        "invalid_workspace_contract",
        "Invalid effect_certainty.",
    )
    _require(
        checked["acknowledgment_state"] in ACKNOWLEDGMENT_STATES,
        "invalid_workspace_contract",
        "Invalid acknowledgment_state.",
    )
    _require(
        checked["next_safe_action"] in NEXT_SAFE_ACTIONS,
        "invalid_workspace_contract",
        f"Invalid next_safe_action {checked['next_safe_action']!r}.",
    )
    _require(
        checked["authority_mode"] in AUTHORITY_MODES,
        "invalid_workspace_contract",
        "Invalid authority_mode.",
    )
    _require(
        checked["writer_eligibility"] in WRITER_ELIGIBILITIES,
        "invalid_workspace_contract",
        "Invalid writer_eligibility.",
    )
    if checked["authority_mode"] == "read_only_replica":
        _require(
            checked["writer_eligibility"] != "eligible_native_owner",
            "readonly_copy_cannot_write",
            "read_only_replica checkpoint cannot claim eligible_native_owner.",
        )
        _require(
            checked["next_safe_action"] != "resume",
            "readonly_copy_cannot_write",
            "read_only_replica checkpoint cannot declare next_safe_action='resume'.",
        )
    if (
        checked["acknowledgment_state"] == "unknown"
        or checked["effect_certainty"] == "unknown"
    ):
        _require(
            checked["next_safe_action"] in {"hold", "reconcile", "inspect"},
            "unsafe_next_action",
            "Unknown ack/effect state cannot declare resume or replay.",
        )
    _check_freshness(checked["freshness"], "checkpoint.freshness")
    _require(
        checked["record_authority"] == "immutable_export",
        "authority_escalation_refused",
        "checkpoint.record_authority must be 'immutable_export'.",
    )
    _require_bounded_str(
        checked["redacted_reason"], "checkpoint.redacted_reason", max_len=512
    )
    _require(
        checked["contains_secrets"] is False
        and checked["contains_raw_prompt"] is False,
        "secret_leak_detected",
        "checkpoint must not contain secrets or raw prompts.",
    )
    _require_nonempty_str(checked["recorded_at"], "checkpoint.recorded_at", max_len=64)
    _scan_no_secrets(checked, "checkpoint")
    return checked


def validate_event(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_EVENT, "event")
    checked = _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "workspace_id",
            "product",
            "run_id",
            "run_namespace",
            "event_id",
            "native_sequence",
            "event_kind",
            "stage_id",
            "revision",
            "subject_ref",
            "correlation_id",
            "causal_parent_event_ids",
            "native_operation_id",
            "artifact_refs",
            "acknowledgment_state",
            "next_safe_action",
            "summary",
            "emitted_at",
            "record_authority",
            "contains_secrets",
            "contains_raw_prompt",
        },
        set(),
        "event",
    )
    _require(
        checked["contract_version"] == CONTRACT_VERSION,
        "unsupported_schema_version",
        f"Unsupported contract_version {checked['contract_version']!r}.",
    )
    _require(
        type(checked["workspace_id"]) is str
        and bool(WORKSPACE_ID_RE.fullmatch(checked["workspace_id"])),
        "invalid_workspace_contract",
        "Invalid workspace_id.",
    )
    _require(
        checked["product"] in PRODUCT_SET,
        "invalid_workspace_contract",
        f"Invalid product {checked['product']!r}.",
    )
    _require_nonempty_str(checked["run_id"], "event.run_id", max_len=128)
    validate_run_namespace(checked["run_namespace"])
    _require_nonempty_str(checked["event_id"], "event.event_id", max_len=128)
    _require_int_ge(checked["native_sequence"], 0, "event.native_sequence")
    _require_nonempty_str(checked["event_kind"], "event.event_kind", max_len=128)
    _require_nonempty_str(checked["stage_id"], "event.stage_id", max_len=128)
    _require_int_ge(checked["revision"], 0, "event.revision")
    _require_hex64(checked["subject_ref"], "event.subject_ref")
    _require_nonempty_str(
        checked["correlation_id"], "event.correlation_id", max_len=128
    )
    _require(
        type(checked["causal_parent_event_ids"]) is list,
        "invalid_workspace_contract",
        "event.causal_parent_event_ids must be a list.",
    )
    for idx, pid in enumerate(checked["causal_parent_event_ids"]):
        _require_nonempty_str(pid, f"event.causal_parent_event_ids[{idx}]", max_len=256)
    if checked["native_operation_id"] is not None:
        _require_nonempty_str(
            checked["native_operation_id"], "event.native_operation_id", max_len=128
        )
    _require(
        type(checked["artifact_refs"]) is list,
        "invalid_workspace_contract",
        "event.artifact_refs must be a list.",
    )
    for idx, aref in enumerate(checked["artifact_refs"]):
        _require_hex64(aref, f"event.artifact_refs[{idx}]")
    _require(
        checked["acknowledgment_state"] in ACKNOWLEDGMENT_STATES,
        "invalid_workspace_contract",
        "Invalid acknowledgment_state.",
    )
    _require(
        checked["next_safe_action"] in NEXT_SAFE_ACTIONS,
        "invalid_workspace_contract",
        "Invalid next_safe_action.",
    )
    _require_bounded_str(checked["summary"], "event.summary", max_len=512)
    _require_nonempty_str(checked["emitted_at"], "event.emitted_at", max_len=64)
    _require(
        checked["record_authority"] == "immutable_export",
        "authority_escalation_refused",
        "event.record_authority must be 'immutable_export'.",
    )
    _require(
        checked["contains_secrets"] is False
        and checked["contains_raw_prompt"] is False,
        "secret_leak_detected",
        "event must not contain secrets or raw prompts.",
    )
    _scan_no_secrets(checked, "event")
    return checked


def validate_capability_matrix(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_CAPABILITIES, "capability_matrix")
    checked = _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "product",
            "product_version",
            "authoritative_store",
            "supports_standalone_without_peers",
            "stages",
            "unsupported_lanes",
        },
        set(),
        "capability_matrix",
    )
    _require(
        checked["contract_version"] == CONTRACT_VERSION,
        "unsupported_schema_version",
        f"Unsupported contract_version {checked['contract_version']!r}.",
    )
    _require(
        checked["product"] in PRODUCT_SET,
        "invalid_workspace_contract",
        f"Invalid product {checked['product']!r}.",
    )
    _require_nonempty_str(
        checked["product_version"], "capability_matrix.product_version", max_len=64
    )
    _require_nonempty_str(
        checked["authoritative_store"],
        "capability_matrix.authoritative_store",
        max_len=128,
    )
    _require(
        checked["supports_standalone_without_peers"] is True,
        "invalid_workspace_contract",
        "supports_standalone_without_peers must be true.",
    )
    stages = checked["stages"]
    _require(
        type(stages) is list and len(stages) >= 1,
        "invalid_workspace_contract",
        "capability_matrix.stages must be a nonempty list.",
    )
    seen: set[str] = set()
    for idx, stage in enumerate(stages):
        st = _check_closed(
            stage,
            {
                "stage_id",
                "inspect",
                "reconcile",
                "resume",
                "replay",
                "hold",
                "read_only_copy_resumable",
                "notes",
            },
            set(),
            f"capability_matrix.stages[{idx}]",
        )
        sid = _require_nonempty_str(
            st["stage_id"], f"stages[{idx}].stage_id", max_len=128
        )
        _require(
            sid not in seen,
            "invalid_workspace_contract",
            f"Duplicate stage_id {sid!r} in capability matrix.",
        )
        seen.add(sid)
        for cap in ("inspect", "reconcile", "resume", "replay"):
            _require(
                st[cap] in CAPABILITY_LEVELS,
                "invalid_workspace_contract",
                f"Invalid capability value for {sid}.{cap}.",
            )
        _require(
            st["hold"] == "supported",
            "invalid_workspace_contract",
            f"Stage {sid} must declare hold='supported'.",
        )
        _require(
            st["read_only_copy_resumable"] is False,
            "readonly_copy_cannot_write",
            f"Stage {sid} must declare read_only_copy_resumable=false.",
        )
        _require_bounded_str(st["notes"], f"stages[{idx}].notes", max_len=512)
    _require(
        type(checked["unsupported_lanes"]) is list,
        "invalid_workspace_contract",
        "unsupported_lanes must be a list.",
    )
    for idx, lane in enumerate(checked["unsupported_lanes"]):
        _require_nonempty_str(lane, f"unsupported_lanes[{idx}]", max_len=256)
    _scan_no_secrets(checked, "capability_matrix")
    return checked


def validate_snapshot_record(
    doc: Any,
    *,
    run_dir: str | Path | None = None,
    verify_bytes: bool = False,
) -> dict[str, Any]:
    _require(
        type(doc) is dict,
        "invalid_workspace_contract",
        "snapshot must be a JSON object.",
    )
    schema = doc.get("schema")
    _require(
        schema in SNAPSHOT_SCHEMAS,
        "unsupported_schema_version",
        f"Unsupported snapshot schema {schema!r}.",
    )
    checked = _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "workspace_id",
            "product",
            "run_namespace",
            "record_id",
            "revision",
            "subject_ref",
            "provenance",
            "artifact_ref",
            "mutates_native_authority",
            "redacted",
            "recorded_at",
        },
        {"title", "external_ref"},
        "snapshot",
    )
    _require(
        checked["contract_version"] == CONTRACT_VERSION,
        "unsupported_schema_version",
        f"Unsupported contract_version {checked['contract_version']!r}.",
    )
    _require(
        type(checked["workspace_id"]) is str
        and bool(WORKSPACE_ID_RE.fullmatch(checked["workspace_id"])),
        "invalid_workspace_contract",
        "Invalid workspace_id.",
    )
    _require(
        checked["product"] in PRODUCT_SET,
        "invalid_workspace_contract",
        "Invalid snapshot product.",
    )
    validate_run_namespace(checked["run_namespace"])
    _require_nonempty_str(checked["record_id"], "snapshot.record_id", max_len=128)
    _require_int_ge(checked["revision"], 1, "snapshot.revision")
    _require_hex64(checked["subject_ref"], "snapshot.subject_ref")
    _require_nonempty_str(checked["provenance"], "snapshot.provenance", max_len=256)
    if "title" in checked and checked["title"] is not None:
        _require_bounded_str(checked["title"], "snapshot.title", max_len=256)
    if "external_ref" in checked and checked["external_ref"] is not None:
        _require_bounded_str(
            checked["external_ref"], "snapshot.external_ref", max_len=256
        )
    validate_artifact_ref(
        checked["artifact_ref"], run_dir=run_dir, verify_bytes=verify_bytes
    )
    _require(
        checked["mutates_native_authority"] is False,
        "authority_escalation_refused",
        "Snapshot cannot mutate native authority.",
    )
    _require(
        checked["redacted"] is True,
        "secret_leak_detected",
        "Snapshot must be redacted.",
    )
    _require_nonempty_str(checked["recorded_at"], "snapshot.recorded_at", max_len=64)
    _scan_no_secrets(checked, "snapshot")
    return checked


def validate_derived_status(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_DERIVED_STATUS, "derived_status")
    checked = _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "workspace_id",
            "authoritative",
            "disposable",
            "dispatch_authority",
            "causal_order_status",
            "products",
            "timeline",
            "unrelated_pairs",
            "issues",
        },
        set(),
        "derived_status",
    )
    _require(
        checked["contract_version"] == CONTRACT_VERSION,
        "unsupported_schema_version",
        f"Unsupported contract_version {checked['contract_version']!r}.",
    )
    _require(
        type(checked["workspace_id"]) is str
        and bool(WORKSPACE_ID_RE.fullmatch(checked["workspace_id"])),
        "invalid_workspace_contract",
        "Invalid workspace_id.",
    )
    _require(
        checked["authoritative"] is False,
        "authority_escalation_refused",
        "derived_status.authoritative must be false.",
    )
    _require(
        checked["disposable"] is True,
        "invalid_workspace_contract",
        "derived_status.disposable must be true.",
    )
    _require(
        checked["dispatch_authority"] is False,
        "authority_escalation_refused",
        "derived_status.dispatch_authority must be false.",
    )
    _require(
        checked["causal_order_status"]
        in {"total_causal_order", "partial_order_unknown_concurrent", "empty"},
        "invalid_workspace_contract",
        "Invalid causal_order_status.",
    )
    prods = _check_closed(
        checked["products"], set(PRODUCTS), set(), "derived_status.products"
    )
    for prod in PRODUCTS:
        ps = _check_closed(
            prods[prod],
            {"presence", "failed_gate", "run_count", "runs"},
            set(),
            f"derived_status.products.{prod}",
        )
        _require(
            ps["presence"] in PRESENCE_STATES,
            "invalid_workspace_contract",
            f"Invalid presence for {prod}.",
        )
        _require(
            type(ps["failed_gate"]) is bool,
            "invalid_workspace_contract",
            f"failed_gate must be boolean for {prod}.",
        )
        if ps["presence"] == "absent":
            _require(
                ps["failed_gate"] is False,
                "invalid_workspace_contract",
                f"Absent peer {prod} must not be marked failed_gate=true.",
            )
        _require_int_ge(ps["run_count"], 0, f"{prod}.run_count")
        _require(
            type(ps["runs"]) is list and len(ps["runs"]) == ps["run_count"],
            "invalid_workspace_contract",
            f"{prod}.run_count must match runs length.",
        )
    _require(
        type(checked["timeline"]) is list,
        "invalid_workspace_contract",
        "derived_status.timeline must be a list.",
    )
    _require(
        type(checked["unrelated_pairs"]) is list,
        "invalid_workspace_contract",
        "derived_status.unrelated_pairs must be a list.",
    )
    _require(
        type(checked["issues"]) is list,
        "invalid_workspace_contract",
        "derived_status.issues must be a list.",
    )
    _scan_no_secrets(checked, "derived_status")
    return checked


def review_sensei_capability_matrix(
    *, product_version: str = "6.0.0"
) -> dict[str, Any]:
    """Return the validated ReviewSensei native capability matrix."""
    doc: dict[str, Any] = {
        "schema": SCHEMA_CAPABILITIES,
        "contract_version": CONTRACT_VERSION,
        "product": PRODUCT_NAME,
        "product_version": product_version,
        "authoritative_store": "local session ledger / hosted v6 PR ledger",
        "supports_standalone_without_peers": True,
        "stages": [
            {
                "stage_id": "review:local-session",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": (
                    "Standalone LocalSessionLedger remains authoritative; "
                    "replays return retained exact-head results with zero model calls."
                ),
            },
            {
                "stage_id": "review:batch",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": (
                    "Completed authenticated PR-resident batches are reusable; "
                    "incomplete or ambiguous batches hold."
                ),
            },
            {
                "stage_id": "review:publish",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": (
                    "Reconciles original PR check/review ID against native App "
                    "readback; ambiguous write intents remain held."
                ),
            },
            {
                "stage_id": "review:check-readback",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "unsupported",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": (
                    "Read-only exact-head verification of native GitHub App "
                    "check run, review verdict, and resolved thread IDs."
                ),
            },
        ],
        "unsupported_lanes": list(UNSUPPORTED_REVIEW_LANES),
    }
    return validate_capability_matrix(doc)


def initialize_workspace_root(
    sensei_root: str | Path,
    *,
    workspace_id: str | None = None,
    storage_backend: Mapping[str, Any] | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Initialize or validate ``<sensei-root>/workspace.v1.json`` idempotently."""
    root = Path(sensei_root)
    if root.exists() or root.is_symlink():
        _require_regular_non_symlink(root, allow_missing=False, expect_dir=True)
    else:
        root.mkdir(parents=True, exist_ok=True)

    manifest_path = root / WORKSPACE_ROOT_FILENAME
    if manifest_path.exists() or manifest_path.is_symlink():
        existing = validate_workspace_root_manifest(
            _load_json_no_symlink(manifest_path)
        )
        if workspace_id is not None and existing["workspace_id"] != workspace_id:
            raise WorkspaceContractError(
                "workspace_id_mismatch",
                f"Existing workspace_id {existing['workspace_id']!r} conflicts with requested {workspace_id!r}.",
            )
        if storage_backend is not None:
            _check_storage_backend(dict(storage_backend), "storage_backend")
        return existing

    backend = (
        _check_storage_backend(dict(storage_backend), "storage_backend")
        if storage_backend is not None
        else default_storage_backend()
    )
    resolved_ws_id = workspace_id or (
        "ws-review-" + sha256_hex(str(root.resolve(strict=False)).encode("utf-8"))[:12]
    )
    doc: dict[str, Any] = {
        "schema": SCHEMA_ROOT,
        "contract_version": CONTRACT_VERSION,
        "layout_version": WORKSPACE_LAYOUT_VERSION,
        "workspace_id": resolved_ws_id,
        "created_at": created_at or utc_now_iso(),
        "authority_model": "per_product_native_owner",
        "storage_backend": backend,
        "privacy_policy": {
            "shared_exports_redacted": True,
            "forbid_secrets": True,
            "forbid_raw_prompts": True,
            "allow_private_logs": False,
        },
        "retention_policy": {
            "keep_all_originals": True,
            "retain_unknown_effects": True,
            "retain_pending_operations": True,
            "retain_allowances": True,
            "min_retention_days": 30,
        },
    }
    validated = validate_workspace_root_manifest(doc)
    _atomic_write_bytes(manifest_path, canonical_json_bytes(validated) + b"\n")
    return validated
