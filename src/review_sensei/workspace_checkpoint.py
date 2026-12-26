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
import heapq
import json
import os
import re
import shutil
import stat
import tempfile
from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .configuration import load_configuration
from .errors import ReviewInputError
from .sanitization import sanitize_text
from .session.local_ledger import LocalSessionLedger
from .session.record import SessionIdentity, SessionRecord, _safe_ledger_name

CONTRACT_VERSION = "1.0.0"
WORKSPACE_LAYOUT_VERSION = 1

MANAGER_124_COMMIT_PIN = "bf93672"
MANAGER_124_FIXTURE_MANIFEST_SHA256 = (
    "584dc8d27c5d8ce72bed08627381fc5aaebee57e47be092ccd1ebe33d7e5f075"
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


def ensure_run_subdirs(rdir: Path) -> None:
    if rdir.exists() or rdir.is_symlink():
        _require_regular_non_symlink(rdir, allow_missing=False, expect_dir=True)
    else:
        rdir.mkdir(parents=True, exist_ok=True)
    for sub in RUN_SUBDIRS:
        sub_path = rdir / sub
        if sub_path.exists() or sub_path.is_symlink():
            _require_regular_non_symlink(sub_path, allow_missing=False, expect_dir=True)
        else:
            sub_path.mkdir(parents=True, exist_ok=True)
    (rdir / "artifacts" / "sha256").mkdir(parents=True, exist_ok=True)


def write_redacted_artifact(
    rdir: Path,
    payload: Mapping[str, Any] | bytes,
    *,
    kind: str,
    producer_run_id: str,
    schema_version: str,
    subject_ref: str,
    classification: str = "native_receipt_export",
    provenance: str = "review_sensei_native",
    media_type: str = "application/json",
    producer: str = PRODUCT_NAME,
) -> dict[str, Any]:
    """Write redacted bytes to ``artifacts/sha256/<sha256>`` and return ArtifactRef."""
    if isinstance(payload, bytes):
        raw = payload
        if media_type.lower() == "application/json":
            parsed = json.loads(raw.decode("utf-8"))
            _scan_no_secrets(parsed, f"artifact:{kind}")
        else:
            _scan_no_secrets(raw.decode("utf-8", errors="replace"), f"artifact:{kind}")
    else:
        plain = dict(payload)
        _scan_no_secrets(plain, f"artifact:{kind}")
        raw = canonical_json_bytes(plain)

    digest = sha256_hex(raw)
    rel = f"artifacts/sha256/{digest}"
    dest = rdir / rel
    if not dest.exists():
        _atomic_write_bytes(dest, raw)
    else:
        _require_regular_non_symlink(dest, allow_missing=False, expect_dir=False)
        existing_raw = dest.read_bytes()
        _require(
            sha256_hex(existing_raw) == digest,
            "artifact_digest_mismatch",
            f"Existing artifact blob at {rel} failed digest check.",
        )

    ref: dict[str, Any] = {
        "schema": SCHEMA_ARTIFACT_REF,
        "sha256": digest,
        "bytes": len(raw),
        "media_type": media_type,
        "relative_path": rel,
        "kind": kind,
        "producer": producer,
        "producer_run_id": producer_run_id,
        "schema_version": schema_version,
        "subject_ref": subject_ref,
        "classification": classification,
        "provenance": provenance,
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    return validate_artifact_ref(ref, run_dir=rdir, verify_bytes=True)


def _event_key(ev: Mapping[str, Any]) -> str:
    return f"{ev['product']}/{ev['run_id']}/{ev['event_id']}"


def order_events_causally(raw_events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Deduplicate, verify monotonic sequences, and compute causal partial order.

    Wall-clock timestamps (``emitted_at``) are never used to invent event order.
    """
    deduped: dict[str, dict[str, Any]] = {}
    key_to_digest: dict[str, str] = {}
    event_id_to_keys: dict[str, list[str]] = defaultdict(list)
    by_producer: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for raw_ev in raw_events:
        ev = validate_event(dict(raw_ev))
        key = _event_key(ev)
        digest = sha256_hex(canonical_json_bytes(ev))
        if key in deduped:
            _require(
                key_to_digest[key] == digest,
                "corrupt_event_log",
                f"Conflicting duplicate event payload for {key}.",
            )
            continue
        deduped[key] = ev
        key_to_digest[key] = digest
        event_id_to_keys[ev["event_id"]].append(key)
        by_producer[(ev["product"], ev["run_id"])].append(ev)

    if not deduped:
        return {
            "events": [],
            "causal_order_status": "empty",
            "unrelated_pairs": [],
            "deduped_duplicates": 0,
        }

    edges: dict[str, set[str]] = {k: set() for k in deduped}
    indegree: dict[str, int] = {k: 0 for k in deduped}
    for (prod, rid), evs in by_producer.items():
        evs.sort(key=lambda item: item["native_sequence"])
        seen_seqs: set[int] = set()
        for idx, ev in enumerate(evs):
            seq = ev["native_sequence"]
            _require(
                seq not in seen_seqs,
                "corrupt_event_log",
                f"Duplicate native_sequence {seq} for {prod}/{rid}.",
            )
            seen_seqs.add(seq)
            if idx > 0:
                prev_key = _event_key(evs[idx - 1])
                curr_key = _event_key(ev)
                if curr_key not in edges[prev_key]:
                    edges[prev_key].add(curr_key)
                    indegree[curr_key] += 1

    for key, ev in deduped.items():
        for parent_ref in ev["causal_parent_event_ids"]:
            if parent_ref in deduped:
                parent_key = parent_ref
            else:
                matches = event_id_to_keys.get(parent_ref, [])
                if len(matches) == 1:
                    parent_key = matches[0]
                else:
                    continue
            if parent_key == key:
                raise WorkspaceContractError(
                    "corrupt_event_log",
                    f"Event {key} references itself as causal parent.",
                )
            pev = deduped[parent_key]
            if (pev["product"], pev["run_id"]) == (ev["product"], ev["run_id"]):
                _require(
                    pev["native_sequence"] < ev["native_sequence"],
                    "corrupt_event_log",
                    f"Causal sequence regression in {ev['product']}/{ev['run_id']}: "
                    f"{pev['event_id']} (seq {pev['native_sequence']}) -> "
                    f"{ev['event_id']} (seq {ev['native_sequence']}).",
                )
            if key not in edges[parent_key]:
                edges[parent_key].add(key)
                indegree[key] += 1

    heap: list[str] = [k for k, deg in indegree.items() if deg == 0]
    heapq.heapify(heap)
    ordered_keys: list[str] = []
    while heap:
        cur = heapq.heappop(heap)
        ordered_keys.append(cur)
        for nxt in sorted(edges[cur]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                heapq.heappush(heap, nxt)
    _require(
        len(ordered_keys) == len(deduped),
        "corrupt_event_log",
        "Cycle detected in causal event graph.",
    )

    reachable: dict[str, set[str]] = {k: set() for k in ordered_keys}
    for key in reversed(ordered_keys):
        for nxt in edges[key]:
            reachable[key].add(nxt)
            reachable[key].update(reachable[nxt])

    unrelated_pairs: list[list[str]] = []
    sorted_keys = sorted(deduped.keys())
    for i in range(len(sorted_keys)):
        for j in range(i + 1, len(sorted_keys)):
            a, b = sorted_keys[i], sorted_keys[j]
            if b not in reachable[a] and a not in reachable[b]:
                unrelated_pairs.append([a, b])

    timeline = [
        {
            "product": deduped[k]["product"],
            "run_id": deduped[k]["run_id"],
            "run_namespace": deduped[k]["run_namespace"],
            "event_id": deduped[k]["event_id"],
            "native_sequence": deduped[k]["native_sequence"],
            "event_kind": deduped[k]["event_kind"],
            "stage_id": deduped[k]["stage_id"],
            "revision": deduped[k]["revision"],
            "subject_ref": deduped[k]["subject_ref"],
            "correlation_id": deduped[k]["correlation_id"],
            "causal_parent_event_ids": list(deduped[k]["causal_parent_event_ids"]),
            "acknowledgment_state": deduped[k]["acknowledgment_state"],
            "next_safe_action": deduped[k]["next_safe_action"],
            "summary": deduped[k]["summary"],
        }
        for k in ordered_keys
    ]
    status = (
        "partial_order_unknown_concurrent" if unrelated_pairs else "total_causal_order"
    )
    return {
        "events": timeline,
        "causal_order_status": status,
        "unrelated_pairs": unrelated_pairs,
        "deduped_duplicates": len(raw_events) - len(deduped),
    }


def _read_events_dir(events_dir: Path) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    if not events_dir.exists():
        return collected
    _require_regular_non_symlink(events_dir, allow_missing=False, expect_dir=True)
    for entry in sorted(events_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("."):
            continue
        _require_regular_non_symlink(entry, allow_missing=False, expect_dir=False)
        if entry.suffix == ".jsonl":
            raw_text = entry.read_text(encoding="utf-8")
            for lineno, line in enumerate(raw_text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise WorkspaceContractError(
                        "corrupt_event_log",
                        f"Malformed JSON in {entry.name}:{lineno}.",
                    ) from exc
                _require(
                    type(obj) is dict,
                    "corrupt_event_log",
                    f"{entry.name}:{lineno} must be a JSON object.",
                )
                collected.append(obj)
        elif entry.suffix == ".json":
            obj = _load_json_no_symlink(entry)
            if type(obj) is list:
                for item in obj:
                    _require(
                        type(item) is dict,
                        "corrupt_event_log",
                        f"{entry.name} elements must be JSON objects.",
                    )
                    collected.append(item)
            elif type(obj) is dict:
                collected.append(obj)
            else:
                raise WorkspaceContractError(
                    "corrupt_event_log",
                    f"{entry.name} must be a JSON object or list.",
                )
    return collected


def append_event_jsonl(rdir: Path, event: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and append an immutable event record idempotently to ``events.jsonl``."""
    validated = validate_event(dict(event))
    events_path = rdir / "events" / EVENTS_JSONL_FILENAME
    existing = _read_events_dir(rdir / "events")
    target_key = _event_key(validated)
    target_digest = sha256_hex(canonical_json_bytes(validated))
    for item in existing:
        if _event_key(item) == target_key:
            _require(
                sha256_hex(canonical_json_bytes(item)) == target_digest,
                "corrupt_event_log",
                f"Conflicting duplicate event payload for {target_key}.",
            )
            return validated
    order_events_causally([*existing, validated])
    line = canonical_json_bytes(validated) + b"\n"
    existing_bytes = events_path.read_bytes() if events_path.exists() else b""
    _atomic_write_bytes(events_path, existing_bytes + line)
    return validated


def next_native_sequence(rdir: Path, *, product: str, run_id: str) -> int:
    """Return the next monotonic ``native_sequence`` for ``(product, run_id)``."""
    max_seq = 0
    for ev in _read_events_dir(rdir / "events"):
        if ev.get("product") == product and ev.get("run_id") == run_id:
            seq = ev.get("native_sequence")
            if type(seq) is int and seq > max_seq:
                max_seq = seq
    ckpt_dir = rdir / "checkpoints"
    if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
        for cfile in ckpt_dir.iterdir():
            if not cfile.name.endswith(".checkpoint.json"):
                continue
            try:
                ckpt = _load_json_no_symlink(cfile)
            except WorkspaceContractError:
                continue
            if (
                isinstance(ckpt, dict)
                and ckpt.get("product") == product
                and ckpt.get("run_id") == run_id
                and type(ckpt.get("native_sequence")) is int
                and ckpt["native_sequence"] > max_seq
            ):
                max_seq = ckpt["native_sequence"]
    return max_seq + 1


def write_run_manifest_checked(
    rdir: Path, manifest: Mapping[str, Any]
) -> dict[str, Any]:
    """Validate and write ``manifest.json``, refusing namespace/identity collisions."""
    validated = validate_run_manifest(dict(manifest))
    manifest_path = rdir / RUN_MANIFEST_FILENAME
    if manifest_path.exists() or manifest_path.is_symlink():
        existing = validate_run_manifest(_load_json_no_symlink(manifest_path))
        for field_name in ("product", "repository_id", "native_run_id", "workspace_id"):
            if existing[field_name] != validated[field_name]:
                raise WorkspaceContractError(
                    "run_namespace_collision",
                    f"Existing run manifest binds {field_name}={existing[field_name]!r}, "
                    f"conflicts with {validated[field_name]!r}.",
                )
    _atomic_write_bytes(manifest_path, canonical_json_bytes(validated) + b"\n")
    return validated


def rebuild_derived_status(
    sensei_root: str | Path,
    *,
    expected_workspace_id: str | None = None,
    verify_artifacts: bool = True,
) -> dict[str, Any]:
    """Strictly read-only rebuild of derived status and causal timeline."""
    root = Path(sensei_root)
    _require_regular_non_symlink(root, allow_missing=False, expect_dir=True)
    root_manifest = validate_workspace_root_manifest(
        _load_json_no_symlink(root / WORKSPACE_ROOT_FILENAME)
    )
    ws_id = root_manifest["workspace_id"]
    if expected_workspace_id is not None:
        _require(
            ws_id == expected_workspace_id,
            "workspace_id_mismatch",
            f"Expected workspace_id {expected_workspace_id!r}, got {ws_id!r}.",
        )

    products_summary: dict[str, dict[str, Any]] = {}
    all_events: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []

    for product in PRODUCTS:
        runs_dir = root / product / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs"
        if not runs_dir.exists() and not runs_dir.is_symlink():
            prod_dir = root / product
            incompat = False
            if prod_dir.exists() and not prod_dir.is_symlink() and prod_dir.is_dir():
                for child in sorted(prod_dir.iterdir(), key=lambda p: p.name):
                    if (
                        child.name.startswith("v")
                        and child.name != f"v{WORKSPACE_LAYOUT_VERSION}"
                    ):
                        incompat = True
                        issues.append(
                            {
                                "code": "unsupported_layout_version",
                                "product": product,
                                "run_namespace": None,
                                "message": f"Found unsupported layout directory {product}/{child.name}.",
                            }
                        )
            products_summary[product] = {
                "presence": "incompatible_version" if incompat else "absent",
                "failed_gate": False,
                "run_count": 0,
                "runs": [],
            }
            continue

        _require_regular_non_symlink(runs_dir, allow_missing=False, expect_dir=True)
        run_entries = [
            p
            for p in sorted(runs_dir.iterdir(), key=lambda item: item.name)
            if not p.name.startswith(".")
        ]
        if not run_entries:
            products_summary[product] = {
                "presence": "absent",
                "failed_gate": False,
                "run_count": 0,
                "runs": [],
            }
            continue

        run_summaries: list[dict[str, Any]] = []
        prod_presence = "present"

        for rdir in run_entries:
            if not rdir.is_dir() or rdir.is_symlink():
                prod_presence = "corrupt"
                issues.append(
                    {
                        "code": "unsafe_workspace_path",
                        "product": product,
                        "run_namespace": rdir.name,
                        "message": "Run directory is not a regular directory.",
                    }
                )
                run_summaries.append(
                    {
                        "run_namespace": rdir.name,
                        "native_run_id": None,
                        "repository_id": None,
                        "subject_ref": None,
                        "admitted_revision": None,
                        "authority_mode": None,
                        "writer_eligibility": None,
                        "freshness_mode": None,
                        "presence": "corrupt",
                        "last_stage_id": None,
                        "last_safe_action": "hold",
                        "event_count": 0,
                        "verified_artifact_count": 0,
                        "missing_or_corrupt_artifacts": 0,
                    }
                )
                continue

            manifest_path = rdir / RUN_MANIFEST_FILENAME
            try:
                manifest = validate_run_manifest(_load_json_no_symlink(manifest_path))
                _require(
                    manifest["workspace_id"] == ws_id,
                    "workspace_id_mismatch",
                    "Run manifest workspace_id does not match root.",
                )
                _require(
                    manifest["product"] == product,
                    "invalid_workspace_contract",
                    "Run manifest product does not match directory.",
                )
                _require(
                    manifest["run_namespace"] == rdir.name,
                    "run_namespace_collision",
                    "Run manifest run_namespace does not match directory name.",
                )
            except WorkspaceContractError as exc:
                rp = (
                    "incompatible_version"
                    if exc.code
                    in {"unsupported_schema_version", "unsupported_layout_version"}
                    else "corrupt"
                )
                if prod_presence == "present":
                    prod_presence = rp
                issues.append(
                    {
                        "code": exc.code,
                        "product": product,
                        "run_namespace": rdir.name,
                        "message": str(exc)[:512],
                    }
                )
                run_summaries.append(
                    {
                        "run_namespace": rdir.name,
                        "native_run_id": None,
                        "repository_id": None,
                        "subject_ref": None,
                        "admitted_revision": None,
                        "authority_mode": None,
                        "writer_eligibility": None,
                        "freshness_mode": None,
                        "presence": rp,
                        "last_stage_id": None,
                        "last_safe_action": (
                            "unsupported" if rp == "incompatible_version" else "hold"
                        ),
                        "event_count": 0,
                        "verified_artifact_count": 0,
                        "missing_or_corrupt_artifacts": 0,
                    }
                )
                continue

            run_presence = "present"
            verified_artifacts = 0
            bad_artifacts = 0
            seen_artifact_digests: set[str] = set()
            last_stage_id: str | None = None
            last_safe_action = "inspect"
            last_seq = -1

            ckpt_dir = rdir / "checkpoints"
            if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
                for cfile in sorted(ckpt_dir.iterdir(), key=lambda p: p.name):
                    if not cfile.name.endswith(".checkpoint.json"):
                        continue
                    try:
                        ckpt = validate_checkpoint(
                            _load_json_no_symlink(cfile),
                            run_dir=rdir,
                            verify_bytes=False,
                        )
                        if ckpt["native_sequence"] >= last_seq:
                            last_seq = ckpt["native_sequence"]
                            last_stage_id = ckpt["stage_id"]
                            last_safe_action = ckpt["next_safe_action"]
                        if verify_artifacts:
                            for ref in (*ckpt["input_refs"], *ckpt["output_refs"]):
                                if ref["sha256"] in seen_artifact_digests:
                                    continue
                                seen_artifact_digests.add(ref["sha256"])
                                try:
                                    validate_artifact_ref(
                                        ref, run_dir=rdir, verify_bytes=True
                                    )
                                    verified_artifacts += 1
                                except WorkspaceContractError as exc:
                                    bad_artifacts += 1
                                    run_presence = "corrupt"
                                    last_safe_action = "hold"
                                    issues.append(
                                        {
                                            "code": exc.code,
                                            "product": product,
                                            "run_namespace": rdir.name,
                                            "message": str(exc)[:512],
                                        }
                                    )
                    except WorkspaceContractError as exc:
                        run_presence = "corrupt"
                        last_safe_action = "hold"
                        issues.append(
                            {
                                "code": exc.code,
                                "product": product,
                                "run_namespace": rdir.name,
                                "message": str(exc)[:512],
                            }
                        )

            if (
                manifest["freshness"]["mode"] in {"last_seen_export", "offline_archive"}
                and run_presence == "present"
            ):
                run_presence = "stale"

            run_events: list[dict[str, Any]] = []
            try:
                run_events = _read_events_dir(rdir / "events")
                for ev in run_events:
                    _require(
                        ev["workspace_id"] == ws_id
                        and ev["product"] == product
                        and ev["run_namespace"] == rdir.name,
                        "corrupt_event_log",
                        "Event identity does not match run manifest.",
                    )
                    all_events.append(ev)
            except WorkspaceContractError as exc:
                run_presence = "corrupt"
                last_safe_action = "hold"
                issues.append(
                    {
                        "code": exc.code,
                        "product": product,
                        "run_namespace": rdir.name,
                        "message": str(exc)[:512],
                    }
                )

            if run_presence == "corrupt":
                prod_presence = "corrupt"
            elif run_presence == "stale" and prod_presence == "present":
                prod_presence = "stale"

            run_summaries.append(
                {
                    "run_namespace": rdir.name,
                    "native_run_id": manifest["native_run_id"],
                    "repository_id": manifest["repository_id"],
                    "subject_ref": manifest["subject_ref"],
                    "admitted_revision": manifest["admitted_revision"],
                    "authority_mode": manifest["authority_mode"],
                    "writer_eligibility": manifest["writer_eligibility"],
                    "freshness_mode": manifest["freshness"]["mode"],
                    "presence": run_presence,
                    "last_stage_id": last_stage_id,
                    "last_safe_action": last_safe_action,
                    "event_count": len(run_events),
                    "verified_artifact_count": verified_artifacts,
                    "missing_or_corrupt_artifacts": bad_artifacts,
                }
            )

        products_summary[product] = {
            "presence": prod_presence,
            "failed_gate": False,
            "run_count": len(run_summaries),
            "runs": run_summaries,
        }

    try:
        ordered = order_events_causally(all_events)
    except WorkspaceContractError as exc:
        ordered = {
            "events": [],
            "causal_order_status": "empty",
            "unrelated_pairs": [],
        }
        issues.append(
            {
                "code": exc.code,
                "product": None,
                "run_namespace": None,
                "message": str(exc)[:512],
            }
        )

    derived: dict[str, Any] = {
        "schema": SCHEMA_DERIVED_STATUS,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": ws_id,
        "authoritative": False,
        "disposable": True,
        "dispatch_authority": False,
        "causal_order_status": ordered["causal_order_status"],
        "products": products_summary,
        "timeline": ordered["events"],
        "unrelated_pairs": ordered["unrelated_pairs"],
        "issues": issues,
    }
    return validate_derived_status(derived)


def render_timeline_markdown(derived_status: Mapping[str, Any]) -> str:
    """Render a deterministic, bounded Markdown summary of derived status."""
    validated = validate_derived_status(dict(derived_status))
    lines = [
        f"# Sensei Workspace Timeline ({validated['workspace_id']})",
        "",
        "> Derived, disposable read-only view (`authoritative: false`, `dispatch_authority: false`).",
        f"> Causal order status: `{validated['causal_order_status']}`",
        "",
        "## Products",
        "",
        "| Product | Presence | Runs | Last Stage | Freshness | Writer Eligibility | Next Safe Action |",
        "| --- | --- | ---: | --- | --- | --- | --- |",
    ]
    for product in PRODUCTS:
        ps = validated["products"][product]
        if not ps["runs"]:
            lines.append(f"| `{product}` | `{ps['presence']}` | 0 | - | - | - | - |")
            continue
        for run in ps["runs"]:
            lines.append(
                f"| `{product}` | `{run['presence']}` | {ps['run_count']} | "
                f"`{run['last_stage_id'] or '-'}` | `{run['freshness_mode'] or '-'}` | "
                f"`{run['writer_eligibility'] or '-'}` | `{run['last_safe_action']}` |"
            )
    lines.extend(["", "## Causal Event Timeline", ""])
    if not validated["timeline"]:
        lines.append("_No events exported._")
    else:
        for ev in validated["timeline"]:
            parents = ", ".join(ev["causal_parent_event_ids"]) or "root"
            lines.append(
                f"- `{ev['product']}` / `{ev['event_id']}` (seq `{ev['native_sequence']}`, "
                f"stage `{ev['stage_id']}`, rev `{ev['revision']}`, "
                f"ack `{ev['acknowledgment_state']}`, next `{ev['next_safe_action']}`, "
                f"parents: `{parents}`): {ev['summary']}"
            )
    if validated["unrelated_pairs"]:
        lines.extend(["", "## Unknown Concurrent Order Pairs", ""])
        for a, b in validated["unrelated_pairs"]:
            lines.append(f"- `{a}` || `{b}` (no causal link; wall clock ignored)")
    if validated["issues"]:
        lines.extend(["", "## Issues", ""])
        for iss in validated["issues"]:
            lines.append(
                f"- `{iss['code']}` ({iss['product'] or 'workspace'}/{iss['run_namespace'] or '-'}): {iss['message']}"
            )
    lines.append("")
    return "\n".join(lines)


def write_derived_status_views(
    sensei_root: str | Path,
    *,
    run_dir: Path | None = None,
    verify_artifacts: bool = True,
) -> dict[str, Any]:
    """Rebuild and write disposable ``status/derived-status.json`` and ``timeline.md``."""
    derived = rebuild_derived_status(sensei_root, verify_artifacts=verify_artifacts)
    rendered_md = render_timeline_markdown(derived)
    status_targets: list[Path] = []
    if run_dir is not None:
        status_targets.append(run_dir / "status")
    else:
        runs_dir = (
            Path(sensei_root) / PRODUCT_NAME / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs"
        )
        if runs_dir.exists() and not runs_dir.is_symlink() and runs_dir.is_dir():
            for child in sorted(runs_dir.iterdir(), key=lambda p: p.name):
                if child.is_dir() and not child.is_symlink():
                    status_targets.append(child / "status")
    for status_dir in status_targets:
        status_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write_bytes(
            status_dir / DERIVED_STATUS_FILENAME,
            canonical_json_bytes(derived) + b"\n",
        )
        _atomic_write_bytes(
            status_dir / TIMELINE_MARKDOWN_FILENAME,
            rendered_md.encode("utf-8"),
        )
    return derived


def _ledger_file_stat(path: Path) -> tuple[str, int | None, int | None]:
    if path.exists() and not path.is_symlink():
        st = os.lstat(path)
        raw = path.read_bytes()
        return sha256_hex(raw), int(st.st_ino), int(st.st_dev)
    return sha256_hex(str(path).encode("utf-8")), None, None


def _extract_local_finding_instances(
    record: SessionRecord,
    *,
    head_sha: str,
) -> list[dict[str, Any]]:
    instances: list[dict[str, Any]] = []
    for disp in record.dispositions:
        fp = disp.get("fingerprint")
        if not isinstance(fp, str) or not fp.strip():
            continue
        disp_head = disp.get("head_sha")
        head_match = disp_head is None or disp_head == head_sha
        instance_id = disp.get("instance_id") or disp.get("finding_reference") or fp
        instances.append(
            {
                "instance_id": str(instance_id)[:128],
                "fingerprint": fp[:128],
                "disposition": str(
                    disp.get("action") or disp.get("disposition") or "recorded"
                )[:64],
                "head_sha": str(disp_head) if isinstance(disp_head, str) else None,
                "active_for_current_head": bool(head_match),
            }
        )
    return instances


def project_local_session_run(
    sensei_root: str | Path,
    *,
    ledger: LocalSessionLedger,
    identity: SessionIdentity,
    base_sha: str | None,
    head_sha: str,
    workspace_id: str | None = None,
    native_run_id: str | None = None,
    correlation_id: str | None = None,
    story_id: str | None = None,
    ticket_refs: Sequence[str] = (),
    authority_mode: str = "native_authoritative",
    adopted_from: str | None = None,
    provider_calls: int | None = None,
    external_receipt_refs: Sequence[Mapping[str, Any]] = (),
    admitted_revision: int = 1,
    recorded_at: str | None = None,
) -> dict[str, Any]:
    """Project an authoritative standalone ``LocalSessionLedger`` into Review's workspace.

    Never modifies the authoritative ``LocalSessionLedger`` file.
    """
    _require(
        authority_mode in {"native_authoritative", "adopted_native"},
        "invalid_workspace_contract",
        f"Unsupported local session authority_mode {authority_mode!r}.",
    )
    now_iso = recorded_at or utc_now_iso()
    root_manifest = initialize_workspace_root(
        sensei_root,
        workspace_id=workspace_id,
        created_at=now_iso,
    )
    ws_id = root_manifest["workspace_id"]
    repository_id = (
        identity.repository
        if ":" in identity.repository
        else f"local:{identity.repository}"
    )
    run_id = native_run_id or f"pr-{identity.pull_request}"
    ns = derive_run_namespace(run_id, repository_id)
    rdir = run_directory(sensei_root, PRODUCT_NAME, ns)
    ensure_run_subdirs(rdir)

    ledger_path = (
        ledger.root
        / _safe_ledger_name(identity.repository)
        / f"{identity.pull_request}.json"
    )
    store_sha, inode, device = _ledger_file_stat(ledger_path)
    subject_ref = compute_subject_ref(
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=base_sha,
        head_sha=head_sha,
    )

    loaded = ledger.load(identity)
    record: SessionRecord | None = getattr(loaded, "record", None)

    if loaded.status == "integrity-failed" or loaded.status == "corrupt":
        ack_state = "unknown"
        effect_cert = "unknown"
        exec_state = "unknown"
        next_action = "hold"
        writer_elig = "held_requires_reconcile"
        reason = redact_bounded_text(
            f"local session ledger integrity issue: {loaded.status}"
        )
        tx_head: str | None = None
        reservation_id: str | None = None
        last_committed: str | None = None
        finding_instances: list[dict[str, Any]] = []
        completed_initial = 0
        completed_verify = 0
        failed_attempts = 0
        generation = 0
    elif loaded.status == "missing" or record is None:
        ack_state = "not_started"
        effect_cert = "not_sent"
        exec_state = "not_started"
        next_action = "inspect"
        writer_elig = "eligible_native_owner"
        reason = "local session ledger has no committed record yet"
        tx_head = None
        reservation_id = None
        last_committed = None
        finding_instances = []
        completed_initial = 0
        completed_verify = 0
        failed_attempts = 0
        generation = 0
    else:
        tx = record.transaction
        tx_head = tx.head_sha if tx is not None else None
        reservation_id = record.reservation_id
        last_committed = record.last_committed_reservation_id
        completed_initial = record.completed_initial_reviews
        completed_verify = record.completed_verification_rounds
        failed_attempts = record.failed_attempts
        generation = record.generation
        finding_instances = _extract_local_finding_instances(record, head_sha=head_sha)

        if reservation_id is not None:
            ack_state = "intent_committed"
            effect_cert = "unknown"
            exec_state = "running"
            next_action = "hold"
            writer_elig = "held_requires_reconcile"
            reason = redact_bounded_text(
                f"uncommitted reservation {reservation_id}; hold until native reconciliation"
            )
        elif tx_head is not None and tx_head != head_sha:
            ack_state = "superseded"
            effect_cert = "confirmed"
            exec_state = "completed"
            next_action = "inspect"
            writer_elig = "inspect_only"
            reason = redact_bounded_text(
                f"prior transaction head {tx_head[:12]} superseded by {head_sha[:12]}; old approval not reusable"
            )
        elif last_committed is not None:
            ack_state = "acknowledged"
            effect_cert = "confirmed"
            exec_state = "completed"
            next_action = "replay"
            writer_elig = "eligible_native_owner"
            reason = redact_bounded_text(
                f"committed local reservation {last_committed} verified for head {head_sha[:12]}"
            )
        else:
            ack_state = "not_started"
            effect_cert = "not_sent"
            exec_state = "not_started"
            next_action = "inspect"
            writer_elig = "eligible_native_owner"
            reason = "local session initialized with no committed reservation"

    receipt_payload: dict[str, Any] = {
        "schema": "review.local-session-receipt-export/1.0",
        "repository": identity.repository,
        "pull_request": identity.pull_request,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "transaction_head_sha": tx_head,
        "generation": generation,
        "completed_initial_reviews": completed_initial,
        "completed_verification_rounds": completed_verify,
        "failed_attempts": failed_attempts,
        "reservation_id": reservation_id,
        "last_committed_reservation_id": last_committed,
        "record_sha256": record.record_sha256 if record is not None else None,
        "provider_calls": provider_calls,
        "finding_instances": finding_instances,
        "external_receipt_refs": [dict(item) for item in external_receipt_refs],
        "contains_raw_diff": False,
        "contains_raw_prompt": False,
    }
    receipt_ref = write_redacted_artifact(
        rdir,
        receipt_payload,
        kind="local_session_receipt_export",
        producer_run_id=run_id,
        schema_version="review.local-session-receipt-export/1.0",
        subject_ref=subject_ref,
        classification="native_receipt_export",
        provenance="review_local_session_ledger",
    )

    manifest_path = rdir / RUN_MANIFEST_FILENAME
    created_at = now_iso
    if manifest_path.exists() and not manifest_path.is_symlink():
        try:
            existing_manifest = _load_json_no_symlink(manifest_path)
            if isinstance(existing_manifest, dict) and isinstance(
                existing_manifest.get("created_at"), str
            ):
                created_at = existing_manifest["created_at"]
        except WorkspaceContractError:
            pass

    manifest: dict[str, Any] = {
        "schema": SCHEMA_RUN_MANIFEST,
        "contract_version": CONTRACT_VERSION,
        "layout_version": WORKSPACE_LAYOUT_VERSION,
        "workspace_id": ws_id,
        "product": PRODUCT_NAME,
        "repository_id": repository_id,
        "native_run_id": run_id,
        "run_namespace": ns,
        "story_id": story_id,
        "ticket_refs": list(ticket_refs),
        "subject_ref": subject_ref,
        "admitted_revision": admitted_revision,
        "authority_mode": authority_mode,
        "writer_eligibility": writer_elig,
        "freshness": {
            "mode": "fresh_readback",
            "observed_at": now_iso,
        },
        "storage_backend": dict(root_manifest["storage_backend"]),
        "native_store": {
            "kind": "frozen_bundle",
            "locator": str(ledger_path),
            "native_schema_version": "review.local-session/1.0",
            "identity_sha256": store_sha,
            "inode": inode,
            "device": device,
            "adopted_from": adopted_from,
        },
        "schema_versions": {
            "checkpoint": SCHEMA_CHECKPOINT,
            "event": SCHEMA_EVENT,
            "artifact_ref": SCHEMA_ARTIFACT_REF,
            "native_receipt": "review.local-session-receipt-export/1.0",
        },
        "created_at": created_at,
        "updated_at": now_iso,
        "record_authority": "immutable_export",
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    validated_manifest = write_run_manifest_checked(rdir, manifest)

    seq = next_native_sequence(rdir, product=PRODUCT_NAME, run_id=run_id)
    corr_id = (
        correlation_id or f"review-local:{identity.repository}#{identity.pull_request}"
    )
    op_id = reservation_id or last_committed
    existing_events = _read_events_dir(rdir / "events")
    parent_ids = [existing_events[-1]["event_id"]] if existing_events else []

    checkpoint: dict[str, Any] = {
        "schema": SCHEMA_CHECKPOINT,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": ws_id,
        "product": PRODUCT_NAME,
        "repository_id": repository_id,
        "run_id": run_id,
        "run_namespace": ns,
        "stage_id": "review:local-session",
        "story_id": story_id,
        "revision": admitted_revision,
        "subject_ref": subject_ref,
        "input_refs": [],
        "output_refs": [receipt_ref],
        "native_operation_id": op_id,
        "native_sequence": seq,
        "correlation_id": corr_id,
        "execution_state": exec_state,
        "effect_certainty": effect_cert,
        "acknowledgment_state": ack_state,
        "next_safe_action": next_action,
        "authority_mode": authority_mode,
        "writer_eligibility": writer_elig,
        "freshness": {
            "mode": "fresh_readback",
            "observed_at": now_iso,
        },
        "record_authority": "immutable_export",
        "redacted_reason": reason,
        "contains_secrets": False,
        "contains_raw_prompt": False,
        "recorded_at": now_iso,
    }
    validated_ckpt = validate_checkpoint(checkpoint, run_dir=rdir, verify_bytes=True)
    ckpt_path = rdir / "checkpoints" / f"{seq:04d}-review-local-session.checkpoint.json"
    _atomic_write_bytes(ckpt_path, canonical_json_bytes(validated_ckpt) + b"\n")

    event: dict[str, Any] = {
        "schema": SCHEMA_EVENT,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": ws_id,
        "product": PRODUCT_NAME,
        "run_id": run_id,
        "run_namespace": ns,
        "event_id": f"ev-review-local-{seq}",
        "native_sequence": seq,
        "event_kind": f"review.local_session.{ack_state}.v1",
        "stage_id": "review:local-session",
        "revision": admitted_revision,
        "subject_ref": subject_ref,
        "correlation_id": corr_id,
        "causal_parent_event_ids": parent_ids,
        "native_operation_id": op_id,
        "artifact_refs": [receipt_ref["sha256"]],
        "acknowledgment_state": ack_state,
        "next_safe_action": next_action,
        "summary": reason,
        "emitted_at": now_iso,
        "record_authority": "immutable_export",
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    validated_event = append_event_jsonl(rdir, event)
    derived = write_derived_status_views(sensei_root, run_dir=rdir)

    return {
        "run_dir": str(rdir),
        "run_namespace": ns,
        "manifest": validated_manifest,
        "checkpoint": validated_ckpt,
        "event": validated_event,
        "receipt_ref": receipt_ref,
        "derived_status": derived,
    }


def adopt_local_session(
    sensei_root: str | Path,
    *,
    ledger_root: str | Path,
    repository: str,
    pull_request: int,
    head_sha: str,
    base_sha: str | None = None,
    workspace_id: str | None = None,
    native_run_id: str | None = None,
    correlation_id: str | None = None,
    story_id: str | None = None,
    recorded_at: str | None = None,
) -> dict[str, Any]:
    """Explicitly adopt an existing standalone ``LocalSessionLedger`` in place."""
    ledger_dir = Path(ledger_root)
    _require_regular_non_symlink(ledger_dir, allow_missing=False, expect_dir=True)
    identity = SessionIdentity(repository=repository, pull_request=pull_request)
    ledger = LocalSessionLedger(ledger_dir)
    ledger_path = ledger_dir / _safe_ledger_name(repository) / f"{pull_request}.json"
    _require(
        ledger_path.exists() and not ledger_path.is_symlink(),
        "invalid_workspace_root",
        f"Existing local session ledger file not found: {ledger_path}.",
    )
    return project_local_session_run(
        sensei_root,
        ledger=ledger,
        identity=identity,
        base_sha=base_sha,
        head_sha=head_sha,
        workspace_id=workspace_id,
        native_run_id=native_run_id,
        correlation_id=correlation_id,
        story_id=story_id,
        authority_mode="adopted_native",
        adopted_from=str(ledger_path.resolve(strict=False)),
        recorded_at=recorded_at,
    )


def rollback_workspace_adoption(
    sensei_root: str | Path,
    run_namespace: str,
) -> dict[str, Any]:
    """Remove only workspace projection files for an adopted run.

    Never deletes or modifies the original authoritative ``LocalSessionLedger``.
    """
    ns = validate_run_namespace(run_namespace)
    rdir = run_directory(sensei_root, PRODUCT_NAME, ns)
    _require_regular_non_symlink(rdir, allow_missing=False, expect_dir=True)
    manifest = validate_run_manifest(
        _load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME)
    )
    _require(
        manifest["authority_mode"] == "adopted_native",
        "invalid_workspace_contract",
        "Rollback is only allowed for runs with authority_mode='adopted_native'.",
    )
    original_locator = manifest["native_store"]["locator"]
    shutil.rmtree(rdir)
    return {
        "rolled_back": True,
        "run_namespace": ns,
        "removed_projection_dir": str(rdir),
        "original_store_locator": original_locator,
        "original_store_modified": False,
        "destructive_migration": False,
    }


def reconcile_local_session_workspace(
    sensei_root: str | Path,
    *,
    run_namespace: str,
    ledger: LocalSessionLedger,
    identity: SessionIdentity,
    target_head_sha: str,
    target_base_sha: str | None = None,
) -> dict[str, Any]:
    """Reconcile a workspace projection against the authoritative ``LocalSessionLedger``."""
    ns = validate_run_namespace(run_namespace)
    rdir = run_directory(sensei_root, PRODUCT_NAME, ns)
    manifest = validate_run_manifest(
        _load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME)
    )
    expected_subject = compute_subject_ref(
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=target_base_sha,
        head_sha=target_head_sha,
    )
    try:
        loaded = ledger.load(identity)
    except Exception:
        return {
            "run_namespace": ns,
            "acknowledgment_state": "unknown",
            "effect_certainty": "unknown",
            "next_safe_action": "hold",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": "local_session_ledger_unreadable",
        }

    record: SessionRecord | None = getattr(loaded, "record", None)
    if loaded.status in {"integrity-failed", "corrupt"} or record is None:
        return {
            "run_namespace": ns,
            "acknowledgment_state": "unknown",
            "effect_certainty": "unknown",
            "next_safe_action": "hold",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": f"local_session_status_{loaded.status}",
        }

    if record.reservation_id is not None:
        return {
            "run_namespace": ns,
            "native_operation_id": record.reservation_id,
            "acknowledgment_state": "intent_committed",
            "effect_certainty": "unknown",
            "next_safe_action": "hold",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": "uncommitted_reservation_requires_reconcile",
        }

    if manifest["subject_ref"] != expected_subject:
        return {
            "run_namespace": ns,
            "native_operation_id": record.last_committed_reservation_id,
            "acknowledgment_state": "superseded",
            "effect_certainty": "confirmed",
            "next_safe_action": "inspect",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": "changed_head_old_artifacts_inspect_only",
        }

    ckpt_dir = rdir / "checkpoints"
    if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
        for cfile in sorted(ckpt_dir.iterdir(), key=lambda p: p.name):
            if not cfile.name.endswith(".checkpoint.json"):
                continue
            try:
                validate_checkpoint(
                    _load_json_no_symlink(cfile),
                    run_dir=rdir,
                    verify_bytes=True,
                )
            except WorkspaceContractError as exc:
                return {
                    "run_namespace": ns,
                    "native_operation_id": record.last_committed_reservation_id,
                    "acknowledgment_state": "unknown",
                    "effect_certainty": "unknown",
                    "next_safe_action": "hold",
                    "authoritative_approval": False,
                    "duplicate_provider_calls": 0,
                    "reason": exc.code,
                }

    if record.last_committed_reservation_id is not None:
        return {
            "run_namespace": ns,
            "native_operation_id": record.last_committed_reservation_id,
            "acknowledgment_state": "acknowledged",
            "effect_certainty": "confirmed",
            "next_safe_action": "replay",
            "authoritative_approval": False,
            "duplicate_provider_calls": 0,
            "reason": "committed_exact_head_result_reusable",
        }
    return {
        "run_namespace": ns,
        "native_operation_id": None,
        "acknowledgment_state": "not_started",
        "effect_certainty": "not_sent",
        "next_safe_action": "inspect",
        "authoritative_approval": False,
        "duplicate_provider_calls": 0,
        "reason": "no_committed_reservation",
    }


def inspect_workspace_run(
    sensei_root: str | Path,
    run_namespace: str,
    *,
    now: datetime | None = None,
    verify_artifacts: bool = True,
) -> dict[str, Any]:
    """Inspect a ReviewSensei workspace run with freshness, age, and integrity checks."""
    ns = validate_run_namespace(run_namespace)
    root = Path(sensei_root)
    root_manifest = validate_workspace_root_manifest(
        _load_json_no_symlink(root / WORKSPACE_ROOT_FILENAME)
    )
    rdir = run_directory(root, PRODUCT_NAME, ns)
    manifest = validate_run_manifest(
        _load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME)
    )
    _require(
        manifest["workspace_id"] == root_manifest["workspace_id"],
        "workspace_id_mismatch",
        "Run manifest workspace_id does not match workspace root.",
    )
    current = now if now is not None else datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    observed_dt = parse_iso_utc(manifest["freshness"]["observed_at"])
    age_seconds = max(0.0, (current - observed_dt).total_seconds())

    verified_artifacts = 0
    artifact_errors: list[str] = []
    checkpoints: list[dict[str, Any]] = []
    ckpt_dir = rdir / "checkpoints"
    if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
        for cfile in sorted(ckpt_dir.iterdir(), key=lambda p: p.name):
            if not cfile.name.endswith(".checkpoint.json"):
                continue
            try:
                ckpt = validate_checkpoint(
                    _load_json_no_symlink(cfile),
                    run_dir=rdir,
                    verify_bytes=False,
                )
                checkpoints.append(ckpt)
                if verify_artifacts:
                    for ref in (*ckpt["input_refs"], *ckpt["output_refs"]):
                        try:
                            validate_artifact_ref(ref, run_dir=rdir, verify_bytes=True)
                            verified_artifacts += 1
                        except WorkspaceContractError as exc:
                            artifact_errors.append(f"{exc.code}: {exc}")
            except WorkspaceContractError as exc:
                artifact_errors.append(f"{exc.code}: {exc}")

    latest = (
        max(checkpoints, key=lambda c: c["native_sequence"]) if checkpoints else None
    )
    freshness_mode = manifest["freshness"]["mode"]
    # Workspace projections never constitute an authoritative approval by themselves.
    next_safe_action = (
        "hold"
        if artifact_errors or freshness_mode in {"last_seen_export", "offline_archive"}
        else (latest["next_safe_action"] if latest is not None else "inspect")
    )
    return {
        "workspace_id": root_manifest["workspace_id"],
        "run_namespace": ns,
        "product": PRODUCT_NAME,
        "repository_id": manifest["repository_id"],
        "native_run_id": manifest["native_run_id"],
        "subject_ref": manifest["subject_ref"],
        "authority_mode": manifest["authority_mode"],
        "writer_eligibility": manifest["writer_eligibility"],
        "freshness_mode": freshness_mode,
        "observed_at": manifest["freshness"]["observed_at"],
        "last_seen_age_seconds": round(age_seconds, 3),
        "authoritative_approval": False,
        "checkpoint_count": len(checkpoints),
        "latest_stage_id": latest["stage_id"] if latest is not None else None,
        "latest_acknowledgment_state": (
            latest["acknowledgment_state"] if latest is not None else None
        ),
        "latest_native_operation_id": (
            latest["native_operation_id"] if latest is not None else None
        ),
        "next_safe_action": next_safe_action,
        "verified_artifact_count": verified_artifacts,
        "artifact_errors": artifact_errors,
        "capabilities": review_sensei_capability_matrix(),
    }


def export_read_only_bundle(
    sensei_root: str | Path,
    run_namespace: str,
    output_dir: str | Path,
    *,
    exported_at: str | None = None,
) -> dict[str, Any]:
    """Export an immutable, inspect-only portable bundle with zero writer authority.

    Copies only verified immutable exports and rewrites manifest/checkpoint
    authority metadata to ``read_only_replica`` / ``inspect_only`` /
    ``offline_archive``. Never copies live SQLite WAL/SHM/journal sidecars.
    """
    ns = validate_run_namespace(run_namespace)
    src_root = Path(sensei_root)
    src_root_manifest = validate_workspace_root_manifest(
        _load_json_no_symlink(src_root / WORKSPACE_ROOT_FILENAME)
    )
    src_rdir = run_directory(src_root, PRODUCT_NAME, ns)
    src_manifest = validate_run_manifest(
        _load_json_no_symlink(src_rdir / RUN_MANIFEST_FILENAME)
    )

    dst_root = Path(output_dir)
    if dst_root.exists() or dst_root.is_symlink():
        _require_regular_non_symlink(dst_root, allow_missing=False, expect_dir=True)
    else:
        dst_root.mkdir(parents=True, exist_ok=True)
    dst_rdir = run_directory(dst_root, PRODUCT_NAME, ns)
    ensure_run_subdirs(dst_rdir)

    ts = exported_at or utc_now_iso()
    _atomic_write_bytes(
        dst_root / WORKSPACE_ROOT_FILENAME,
        canonical_json_bytes(src_root_manifest) + b"\n",
    )

    ro_manifest = dict(src_manifest)
    ro_manifest["authority_mode"] = "read_only_replica"
    ro_manifest["writer_eligibility"] = "inspect_only"
    ro_manifest["freshness"] = {"mode": "offline_archive", "observed_at": ts}
    ro_manifest["updated_at"] = ts
    validated_ro_manifest = write_run_manifest_checked(dst_rdir, ro_manifest)

    copied_artifacts = 0
    src_blobs = src_rdir / "artifacts" / "sha256"
    if src_blobs.exists() and not src_blobs.is_symlink() and src_blobs.is_dir():
        for blob in sorted(src_blobs.iterdir(), key=lambda p: p.name):
            if not HEX64_RE.fullmatch(blob.name):
                continue
            _require_regular_non_symlink(blob, allow_missing=False, expect_dir=False)
            raw = blob.read_bytes()
            _require(
                sha256_hex(raw) == blob.name,
                "artifact_digest_mismatch",
                f"Source artifact blob {blob.name} failed integrity check before export.",
            )
            _atomic_write_bytes(dst_rdir / "artifacts" / "sha256" / blob.name, raw)
            copied_artifacts += 1

    copied_checkpoints = 0
    src_ckpts = src_rdir / "checkpoints"
    if src_ckpts.exists() and not src_ckpts.is_symlink() and src_ckpts.is_dir():
        for cfile in sorted(src_ckpts.iterdir(), key=lambda p: p.name):
            if not cfile.name.endswith(".checkpoint.json"):
                continue
            ckpt = validate_checkpoint(
                _load_json_no_symlink(cfile),
                run_dir=src_rdir,
                verify_bytes=True,
            )
            ro_ckpt = dict(ckpt)
            ro_ckpt["authority_mode"] = "read_only_replica"
            ro_ckpt["writer_eligibility"] = "inspect_only"
            ro_ckpt["freshness"] = {"mode": "offline_archive", "observed_at": ts}
            if ro_ckpt["next_safe_action"] == "resume":
                ro_ckpt["next_safe_action"] = "inspect"
            validated_ro_ckpt = validate_checkpoint(
                ro_ckpt, run_dir=dst_rdir, verify_bytes=True
            )
            _atomic_write_bytes(
                dst_rdir / "checkpoints" / cfile.name,
                canonical_json_bytes(validated_ro_ckpt) + b"\n",
            )
            copied_checkpoints += 1

    src_events = _read_events_dir(src_rdir / "events")
    for ev in src_events:
        append_event_jsonl(dst_rdir, ev)

    derived = write_derived_status_views(dst_root, run_dir=dst_rdir)
    return {
        "bundle_root": str(dst_root),
        "run_namespace": ns,
        "manifest": validated_ro_manifest,
        "copied_artifacts": copied_artifacts,
        "copied_checkpoints": copied_checkpoints,
        "event_count": len(src_events),
        "writer_eligibility": "inspect_only",
        "authority_mode": "read_only_replica",
        "derived_status": derived,
    }


def verify_read_only_export(bundle_root: str | Path) -> dict[str, Any]:
    """Independently verify a portable read-only export bundle with zero writer authority."""
    root = Path(bundle_root)
    _require_regular_non_symlink(root, allow_missing=False, expect_dir=True)
    root_manifest = validate_workspace_root_manifest(
        _load_json_no_symlink(root / WORKSPACE_ROOT_FILENAME)
    )
    derived = rebuild_derived_status(root, verify_artifacts=True)
    _require(
        not derived["issues"],
        "invalid_workspace_contract",
        f"Read-only export verification failed with {len(derived['issues'])} issue(s).",
    )
    runs_dir = root / PRODUCT_NAME / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs"
    _require_regular_non_symlink(runs_dir, allow_missing=False, expect_dir=True)
    verified_runs: list[str] = []
    for rdir in sorted(runs_dir.iterdir(), key=lambda p: p.name):
        if not rdir.is_dir() or rdir.is_symlink() or rdir.name.startswith("."):
            continue
        manifest = validate_run_manifest(
            _load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME)
        )
        _require(
            manifest["authority_mode"] == "read_only_replica",
            "readonly_copy_cannot_write",
            "Portable read-only export must have authority_mode='read_only_replica'.",
        )
        _require(
            manifest["writer_eligibility"] != "eligible_native_owner",
            "readonly_copy_cannot_write",
            "Portable read-only export must not claim eligible_native_owner.",
        )
        # Refuse live SQLite WAL/SHM/journal sidecars inside portable exports.
        ckpt_dir = rdir / "checkpoints"
        if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
            for entry in ckpt_dir.iterdir():
                if entry.name.endswith(("-wal", "-shm", "-journal")):
                    raise WorkspaceContractError(
                        "unsafe_workspace_path",
                        f"Portable export contains live SQLite sidecar: {entry.name}.",
                    )
        verified_runs.append(rdir.name)
    return {
        "verified": True,
        "workspace_id": root_manifest["workspace_id"],
        "verified_runs": verified_runs,
        "authoritative_writer_eligible": False,
        "causal_order_status": derived["causal_order_status"],
        "timeline_event_count": len(derived["timeline"]),
    }


__all__ = [
    "ACKNOWLEDGMENT_STATES",
    "ARTIFACT_CLASSIFICATIONS",
    "AUTHORITY_MODES",
    "CAPABILITY_LEVELS",
    "CONTRACT_VERSION",
    "DERIVED_STATUS_FILENAME",
    "EFFECT_CERTAINTIES",
    "EVENTS_JSONL_FILENAME",
    "EXECUTION_STATES",
    "FORBIDDEN_AUTHORITATIVE_BACKENDS",
    "FRESHNESS_MODES",
    "MANAGER_124_COMMIT_PIN",
    "MANAGER_124_FIXTURE_MANIFEST_SHA256",
    "NATIVE_STORE_KINDS",
    "NEXT_SAFE_ACTIONS",
    "PRESENCE_STATES",
    "PRODUCTS",
    "PRODUCT_NAME",
    "PRODUCT_SET",
    "RUN_MANIFEST_FILENAME",
    "RUN_SUBDIRS",
    "SCHEMA_ARTIFACT_REF",
    "SCHEMA_CAPABILITIES",
    "SCHEMA_CHECKPOINT",
    "SCHEMA_DERIVED_STATUS",
    "SCHEMA_DESIGN",
    "SCHEMA_EVENT",
    "SCHEMA_FIXTURE_MANIFEST",
    "SCHEMA_ROOT",
    "SCHEMA_RUN_MANIFEST",
    "SCHEMA_STORY",
    "SCHEMA_TICKET",
    "STORAGE_BACKEND_KINDS",
    "TIMELINE_MARKDOWN_FILENAME",
    "UNSUPPORTED_REVIEW_LANES",
    "WORKSPACE_LAYOUT_VERSION",
    "WORKSPACE_ROOT_FILENAME",
    "WRITER_ELIGIBILITIES",
    "WorkspaceContractError",
    "adopt_local_session",
    "append_event_jsonl",
    "canonical_json_bytes",
    "compute_subject_ref",
    "default_storage_backend",
    "derive_run_namespace",
    "ensure_run_subdirs",
    "export_read_only_bundle",
    "initialize_workspace_root",
    "inspect_workspace_run",
    "next_native_sequence",
    "order_events_causally",
    "parse_iso_utc",
    "project_local_session_run",
    "rebuild_derived_status",
    "reconcile_local_session_workspace",
    "redact_bounded_text",
    "render_timeline_markdown",
    "resolve_sensei_root",
    "review_sensei_capability_matrix",
    "rollback_workspace_adoption",
    "run_directory",
    "sha256_hex",
    "utc_now_iso",
    "validate_artifact_ref",
    "validate_capability_matrix",
    "validate_checkpoint",
    "validate_derived_status",
    "validate_event",
    "validate_run_manifest",
    "validate_run_namespace",
    "validate_snapshot_record",
    "validate_workspace_root_manifest",
    "verify_read_only_export",
    "write_derived_status_views",
    "write_redacted_artifact",
    "write_run_manifest_checked",
]
