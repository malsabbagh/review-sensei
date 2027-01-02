"""Optional Sensei Core activation, build compatibility, and managed audit integration.

Implements ReviewSensei's host side of the frozen ``sensei.activation/1`` and
``sensei.managed-index/1`` contracts (EN-R1, EN-R2, EN-R5) while preserving
100% standalone behavior:

- ``sensei_core`` is NEVER imported at module load time or during unchanged
  standalone invocations.
- Read-only diagnostics (``--core-explain``) and ``preview`` mode never open
  credentials, never dispatch providers or Decision calls, never write durable
  caches/receipts/journals, and always set ``authorization_granted=False`` and
  ``effects_occurred=False``.
- Same-version Review builds missing required adapters (e.g., an older
  ``0.9.12`` build predating snapshot/impact/privacy/dispatch/ledger hooks)
  and incompatible Core builds fail closed with ``incompatible_build`` before
  any effect while keeping standalone commands functional.
- Hosted publication remains explicitly held until separately qualified against
  trusted deployment settings.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _dist_version
from pathlib import Path
from typing import Any, Final

from .architecture_audit.checks import Route
from .architecture_audit.contract import Record, digest, validate_request
from .architecture_audit.impact import audit_impact, audit_summary, native_impact
from .architecture_audit.incremental import run as run_incremental_audit
from .architecture_audit.incremental import save as save_audit_receipt
from .architecture_audit.inventory import inventory
from .architecture_audit.planner import impact_plan_summary, plan
from .core_snapshot import read_snapshot_file, read_snapshot_grant
from .errors import ReviewInputError, ReviewSenseiError
from .execution_ledger import record_read_only_export
from .outbound_privacy import HELD_HOSTED_AND_PUBLICATION_PATHS

ACTIVATION_SCHEMA: Final[str] = "sensei.activation/1"
DIAGNOSTIC_SCHEMA: Final[str] = "sensei.activation-explain/1"
PREVIEW_SCHEMA: Final[str] = "review-sensei.architecture-audit-preview/1"
ENABLED_AUDIT_SCHEMA: Final[str] = "review-sensei.architecture-audit-enabled/1"
REVIEW_PRODUCT_NAME: Final[str] = "review-sensei"
ACTIVATION_MODES: Final[tuple[str, ...]] = ("standalone", "preview", "enabled")
CORE_PINNED_CAPABILITY_DIGEST: Final[str] = (
    "8d783c90149708d53d0361c928f722eed2485f7d68db1752426f2ef3bd4a09d3"
)

# Product-side adapter hooks required for Core enablement. Older builds with
# the same version string (such as published v0.9.12 before 57c1bac6) lack
# these modules/hooks and must be detected as incompatible_build before use.
REVIEW_REQUIRED_ADAPTER_HOOKS: Final[tuple[str, ...]] = (
    "review_sensei.core_snapshot:admit_snapshot",
    "review_sensei.core_snapshot:verify_snapshot",
    "review_sensei.architecture_audit.impact:audit_impact",
    "review_sensei.outbound_privacy:outbound_privacy_scope",
    "review_sensei.transport_intent:AdaptedDispatch",
    "review_sensei.request_packing:decision_intent_digest",
    "review_sensei.execution_ledger:observe_execution_effects",
)

REVIEW_REQUIRED_CORE_CAPABILITIES_OFFLINE: Final[tuple[str, ...]] = (
    "activation.v1",
    "knowledge.v1",
    "knowledge.managed_index.v1",
)
REVIEW_REQUIRED_CORE_CAPABILITIES_API: Final[tuple[str, ...]] = (
    "activation.v1",
    "knowledge.v1",
    "privacy.session.v1",
    "providers.route.v1",
)


def _installed_review_version() -> str:
    try:
        return _dist_version("review-sensei")
    except PackageNotFoundError:
        return "0.9.12"


def _canonical_sha256(value: object) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def _probe_hook(spec: str) -> bool:
    module_name, _, attr_name = spec.partition(":")
    if not module_name or not attr_name:
        return False
    try:
        module = importlib.import_module(module_name)
    except Exception:
        return False
    attr = getattr(module, attr_name, None)
    return attr is not None and (callable(attr) or isinstance(attr, type))


@dataclass(frozen=True)
class ReviewBuildStatus:
    """Installed review-sensei build and adapter hook verification result."""

    distribution: str
    version: str
    compatible: bool
    hooks_verified: bool
    present_adapters: tuple[str, ...]
    missing_adapters: tuple[str, ...]
    adapter_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "distribution": self.distribution,
            "version": self.version,
            "compatible": self.compatible,
            "hooks_verified": self.hooks_verified,
            "present_adapters": list(self.present_adapters),
            "missing_adapters": list(self.missing_adapters),
            "adapter_digest": self.adapter_digest,
        }


def describe_review_build(
    *,
    verify_hooks: bool = True,
    hook_probe: Callable[[str], bool] | None = None,
    version_override: str | None = None,
) -> ReviewBuildStatus:
    """Inspect installed review-sensei build capabilities beyond version strings."""
    probe = _probe_hook if hook_probe is None else hook_probe
    present: list[str] = []
    missing: list[str] = []
    if verify_hooks:
        for spec in REVIEW_REQUIRED_ADAPTER_HOOKS:
            if probe(spec):
                present.append(spec)
            else:
                missing.append(spec)
    else:
        present.extend(REVIEW_REQUIRED_ADAPTER_HOOKS)
    version = version_override or _installed_review_version()
    adapter_digest = _canonical_sha256(
        {
            "distribution": REVIEW_PRODUCT_NAME,
            "version": version,
            "present_adapters": sorted(present),
        }
    )
    return ReviewBuildStatus(
        distribution=REVIEW_PRODUCT_NAME,
        version=version,
        compatible=not missing,
        hooks_verified=verify_hooks and not missing,
        present_adapters=tuple(present),
        missing_adapters=tuple(missing),
        adapter_digest=adapter_digest,
    )


@dataclass(frozen=True)
class CoreActivationOptions:
    """Typed equivalent of --core-profile, --core-mode, --core-explain, --json."""

    profile_path: Path | None = None
    mode: str | None = None
    explain: bool = False
    as_json: bool = False

    @property
    def is_unchanged_standalone(self) -> bool:
        return self.mode is None and self.profile_path is None and not self.explain

    @property
    def requests_core(self) -> bool:
        return (
            self.explain
            or self.profile_path is not None
            or self.mode in ("preview", "enabled")
        )


def add_core_activation_arguments(
    parser: argparse.ArgumentParser, *, add_json_flag: bool = True
) -> None:
    """Add agreed sensei.activation/1 CLI controls without breaking existing options."""
    parser.add_argument(
        "--core-profile",
        type=Path,
        default=None,
        metavar="PATH",
        help="Explicit local sensei.activation/1 operator profile JSON path",
    )
    parser.add_argument(
        "--core-mode",
        choices=ACTIVATION_MODES,
        default=None,
        help="Per-invocation Core activation mode (standalone, preview, enabled)",
    )
    parser.add_argument(
        "--core-explain",
        action="store_true",
        help="Emit redacted Core activation readiness and refusal diagnostics with zero effects",
    )
    if add_json_flag:
        parser.add_argument(
            "--json",
            action="store_true",
            dest="as_json",
            help="Format activation diagnostics or preview output as canonical JSON",
        )


def options_from_namespace(args: argparse.Namespace) -> CoreActivationOptions:
    """Extract typed CoreActivationOptions from parsed CLI arguments."""
    return CoreActivationOptions(
        profile_path=getattr(args, "core_profile", None),
        mode=getattr(args, "core_mode", None),
        explain=bool(getattr(args, "core_explain", False)),
        as_json=bool(getattr(args, "as_json", False))
        or getattr(args, "format", None) == "json",
    )


@dataclass(frozen=True)
class ReviewActivationOutcome:
    """Resolved activation state, redacted explanation doc, and Review build status."""

    effective_mode: str
    status: str
    reason_code: str
    exit_code: int
    core_imported: bool
    explanation: dict[str, Any]
    review_build: ReviewBuildStatus | None = None

    @property
    def is_ready(self) -> bool:
        return self.status == "ready" and self.exit_code == 0


def _fallback_explanation(
    *,
    workflow: str,
    route_class: str,
    requested_mode: str,
    effective_mode: str,
    status: str,
    reason_code: str,
    remediation: str,
    exit_code: int,
    adapter_status: str,
    adapter_kind: str = "absent",
    hooks_verified: bool = False,
    core_version: str | None = None,
    capability_digest: str | None = None,
    coverage: str = "unknown",
    cache_decision: str = "none",
    input_fingerprints: Sequence[tuple[str, str]] = (),
    missing_capabilities: Sequence[str] = (),
) -> dict[str, Any]:
    return {
        "schema": DIAGNOSTIC_SCHEMA,
        "product": REVIEW_PRODUCT_NAME,
        "workflow": workflow,
        "route_class": route_class,
        "requested_mode": requested_mode,
        "effective_mode": effective_mode,
        "core_version": core_version,
        "capability_digest": capability_digest,
        "adapter_compatibility": {
            "status": adapter_status,
            "reason_code": reason_code if adapter_status != "not_required" else "ok",
            "adapter_kind": adapter_kind,
            "hooks_verified": hooks_verified,
            "core_version": core_version,
            "capability_digest": capability_digest,
            "missing_capabilities": list(missing_capabilities),
        },
        "capabilities": {},
        "qualification_scope": (
            "offline_only" if route_class == "offline" else "local_synthetic_only"
        ),
        "config_origins": {
            "mode": ["default"] if requested_mode == "standalone" else ["invocation"]
        },
        "effective_limits": {
            "allow_network": False,
            "budget_units": 0,
            "privacy": "standard",
            "read_roots_count": 0,
            "allowed_routes": ["offline"],
            "cache_enabled": False,
            "max_cache_bytes": 8 * 1024 * 1024,
            "max_cache_age_seconds": 30 * 24 * 60 * 60,
            "required_protections": [],
        },
        "allowed_effects": {
            "import_core": False,
            "network": False,
            "model_dispatch": False,
            "tool_execution": False,
            "workspace_write": False,
            "journal_mutation": False,
            "cache_publication": False,
            "budget_reservation": False,
            "approval_or_publish": False,
        },
        "input_fingerprints": {k: v for k, v in input_fingerprints},
        "coverage": coverage,
        "cache_decision": cache_decision,
        "budget_state": "zero",
        "status": status,
        "reason_code": reason_code,
        "affected_field": None,
        "next_action": remediation,
        "remediation": remediation,
        "exit_code": exit_code,
        "authorization_granted": False,
        "effects_occurred": False,
    }


def format_review_activation_human(doc: Mapping[str, Any]) -> str:
    """Render deterministic, redacted human diagnostics matching JSON output."""
    compat = doc.get("adapter_compatibility") or {}
    limits = doc.get("effective_limits") or {}
    lines = [
        f"schema: {doc.get('schema', DIAGNOSTIC_SCHEMA)}",
        f"product: {doc.get('product', REVIEW_PRODUCT_NAME)}",
        f"workflow: {doc.get('workflow', 'unknown')}",
        f"route_class: {doc.get('route_class', 'offline')}",
        f"mode: requested={doc.get('requested_mode')} effective={doc.get('effective_mode')}",
        f"core_version: {doc.get('core_version') or 'none'}",
        f"capability_digest: {doc.get('capability_digest') or 'none'}",
        (
            "adapter_compatibility: "
            f"status={compat.get('status', 'unknown')} "
            f"adapter={compat.get('adapter_kind', 'absent')} "
            f"hooks_verified={str(bool(compat.get('hooks_verified', False))).lower()} "
            f"reason={compat.get('reason_code', 'unknown')}"
        ),
        f"qualification_scope: {doc.get('qualification_scope', 'offline_only')}",
        f"status: {doc.get('status', 'hold')}",
        f"reason_code: {doc.get('reason_code', 'unknown')}",
        f"exit_code: {doc.get('exit_code', 1)}",
        f"coverage: {doc.get('coverage', 'unknown')}",
        f"cache_decision: {doc.get('cache_decision', 'none')}",
        f"budget_state: {doc.get('budget_state', 'zero')}",
        (
            "limits: "
            f"allow_network={str(bool(limits.get('allow_network', False))).lower()} "
            f"budget_units={limits.get('budget_units', 0)} "
            f"privacy={limits.get('privacy', 'standard')} "
            f"routes={','.join(limits.get('allowed_routes', ['offline']))}"
        ),
        f"authorization_granted: {str(bool(doc.get('authorization_granted', False))).lower()}",
        f"effects_occurred: {str(bool(doc.get('effects_occurred', False))).lower()}",
        f"next_action: {doc.get('next_action') or doc.get('remediation') or ''}",
    ]
    return "\n".join(lines) + "\n"


def resolve_review_activation(
    *,
    workflow: str,
    options: CoreActivationOptions,
    route_class: str = "offline",
    required_capabilities: tuple[str, ...] | None = None,
    admitted_mode: str | None = None,
    grant_state: str = "unspecified",
    source_state: str = "unspecified",
    destination_state: str = "unspecified",
    coverage: str = "unknown",
    cache_decision: str = "none",
    input_fingerprints: tuple[tuple[str, str], ...] = (),
    expected_capability_digest: str | None = CORE_PINNED_CAPABILITY_DIGEST,
    project_restrictions: dict[str, Any] | None = None,
    review_hook_probe: Callable[[str], bool] | None = None,
    review_version_override: str | None = None,
    core_build_override: Any = None,
    hosted: bool = False,
    allow_core_import: bool = True,
) -> ReviewActivationOutcome:
    """Resolve Core activation mode lazily without importing sensei_core in standalone."""
    if options.mode is not None and options.mode not in ACTIVATION_MODES:
        doc = _fallback_explanation(
            workflow=workflow,
            route_class=route_class,
            requested_mode="invalid",
            effective_mode="standalone",
            status="refused",
            reason_code="invalid_mode",
            remediation="Specify one of: standalone, preview, enabled.",
            exit_code=2,
            adapter_status="not_required",
            coverage=coverage,
            cache_decision=cache_decision,
            input_fingerprints=input_fingerprints,
        )
        return ReviewActivationOutcome(
            effective_mode="standalone",
            status="refused",
            reason_code="invalid_mode",
            exit_code=2,
            core_imported=False,
            explanation=doc,
        )

    # Unchanged standalone invocations NEVER import sensei_core.
    if options.is_unchanged_standalone and admitted_mode is None:
        doc = _fallback_explanation(
            workflow=workflow,
            route_class=route_class,
            requested_mode="standalone",
            effective_mode="standalone",
            status="ready",
            reason_code="standalone_default",
            remediation="No action required.",
            exit_code=0,
            adapter_status="not_required",
            coverage=coverage,
            cache_decision=cache_decision,
            input_fingerprints=input_fingerprints,
        )
        return ReviewActivationOutcome(
            effective_mode="standalone",
            status="ready",
            reason_code="standalone_default",
            exit_code=0,
            core_imported=False,
            explanation=doc,
        )

    if (
        options.mode == "standalone"
        and options.profile_path is None
        and not options.explain
    ):
        if admitted_mode in ("preview", "enabled"):
            doc = _fallback_explanation(
                workflow=workflow,
                route_class=route_class,
                requested_mode="standalone",
                effective_mode="standalone",
                status="refused",
                reason_code="admitted_downgrade_forbidden",
                remediation=(
                    "An existing protected operation cannot be resumed as standalone; "
                    "keep its original protection or start a new standalone job."
                ),
                exit_code=1,
                adapter_status="not_required",
                coverage=coverage,
                cache_decision=cache_decision,
                input_fingerprints=input_fingerprints,
            )
            return ReviewActivationOutcome(
                effective_mode="standalone",
                status="refused",
                reason_code="admitted_downgrade_forbidden",
                exit_code=1,
                core_imported=False,
                explanation=doc,
            )
        doc = _fallback_explanation(
            workflow=workflow,
            route_class=route_class,
            requested_mode="standalone",
            effective_mode="standalone",
            status="ready",
            reason_code="standalone_default",
            remediation="No action required.",
            exit_code=0,
            adapter_status="not_required",
            coverage=coverage,
            cache_decision=cache_decision,
            input_fingerprints=input_fingerprints,
        )
        return ReviewActivationOutcome(
            effective_mode="standalone",
            status="ready",
            reason_code="standalone_default",
            exit_code=0,
            core_imported=False,
            explanation=doc,
        )

    # Hosted publication remains held until separately qualified against trusted deployment.
    if hosted and (
        options.mode in ("preview", "enabled") or options.profile_path is not None
    ):
        doc = _fallback_explanation(
            workflow=workflow,
            route_class=route_class,
            requested_mode=options.mode or "enabled",
            effective_mode="standalone",
            status="hold",
            reason_code="unsupported_route",
            remediation=(
                "Hosted publication paths remain held under protected Core activation "
                "until independently qualified against trusted deployment settings."
            ),
            exit_code=1,
            adapter_status="incompatible",
            coverage=coverage,
            cache_decision=cache_decision,
            input_fingerprints=input_fingerprints,
        )
        return ReviewActivationOutcome(
            effective_mode="standalone",
            status="hold",
            reason_code="unsupported_route",
            exit_code=1,
            core_imported=False,
            explanation=doc,
        )

    # Verify Review's own product-side adapter hooks (catches same-version v0.9.12 builds
    # missing core_snapshot/impact/privacy/dispatch/ledger adapters).
    review_build = describe_review_build(
        verify_hooks=True,
        hook_probe=review_hook_probe,
        version_override=review_version_override,
    )
    if not review_build.compatible and (
        options.mode in ("preview", "enabled")
        or options.profile_path is not None
        or options.explain
    ):
        if (
            options.explain
            and options.mode in (None, "standalone")
            and options.profile_path is None
        ):
            # Standalone explain reports incompatible adapters transparently while preserving standalone.
            pass
        else:
            doc = _fallback_explanation(
                workflow=workflow,
                route_class=route_class,
                requested_mode=options.mode or "enabled",
                effective_mode="standalone",
                status="hold",
                reason_code="incompatible_build",
                remediation=(
                    "Upgrade review-sensei to a compatible build containing all required "
                    "Core integration adapters; standalone commands remain usable."
                ),
                exit_code=1,
                adapter_status="incompatible",
                adapter_kind="in_process",
                hooks_verified=False,
                coverage=coverage,
                cache_decision=cache_decision,
                input_fingerprints=input_fingerprints,
                missing_capabilities=review_build.missing_adapters,
            )
            return ReviewActivationOutcome(
                effective_mode="standalone",
                status="hold",
                reason_code="incompatible_build",
                exit_code=1,
                core_imported=False,
                explanation=doc,
                review_build=review_build,
            )

    # Lazy import of optional sensei_core.activation at the requested boundary.
    activation_mod: Any = None
    if allow_core_import:
        try:
            activation_mod = importlib.import_module("sensei_core.activation")
        except ImportError:
            activation_mod = None

    if activation_mod is None:
        if (
            options.explain
            and options.mode in (None, "standalone")
            and options.profile_path is None
            and admitted_mode is None
        ):
            doc = _fallback_explanation(
                workflow=workflow,
                route_class=route_class,
                requested_mode="standalone",
                effective_mode="standalone",
                status="ready",
                reason_code="standalone_default",
                remediation="Install pinned sensei-core wheel to opt into preview or enabled mode.",
                exit_code=0,
                adapter_status="absent",
                coverage=coverage,
                cache_decision=cache_decision,
                input_fingerprints=input_fingerprints,
            )
            return ReviewActivationOutcome(
                effective_mode="standalone",
                status="ready",
                reason_code="standalone_default",
                exit_code=0,
                core_imported=False,
                explanation=doc,
                review_build=review_build,
            )
        req_mode = options.mode or "preview"
        doc = _fallback_explanation(
            workflow=workflow,
            route_class=route_class,
            requested_mode=req_mode,
            effective_mode="standalone",
            status="hold",
            reason_code="core_absent",
            remediation=(
                "Install the compatible sensei-core wheel into the product interpreter "
                "or omit Core opt-in flags to run standalone."
            ),
            exit_code=1,
            adapter_status="absent",
            coverage=coverage,
            cache_decision=cache_decision,
            input_fingerprints=input_fingerprints,
        )
        return ReviewActivationOutcome(
            effective_mode="standalone",
            status="hold",
            reason_code="core_absent",
            exit_code=1,
            core_imported=False,
            explanation=doc,
            review_build=review_build,
        )

    req_caps = (
        required_capabilities
        if required_capabilities is not None
        else (
            REVIEW_REQUIRED_CORE_CAPABILITIES_API
            if route_class == "api"
            else REVIEW_REQUIRED_CORE_CAPABILITIES_OFFLINE
        )
    )
    core_request = activation_mod.ActivationRequest(
        product=REVIEW_PRODUCT_NAME,
        workflow=workflow,
        route_class=route_class,
        requested_mode=options.mode,
        profile_path=options.profile_path,
        project_restrictions=project_restrictions,
        required_capabilities=req_caps,
        admitted_mode=admitted_mode,
        grant_state=grant_state,
        source_state=source_state,
        destination_state=destination_state,
        coverage=coverage,
        cache_decision=cache_decision,
        input_fingerprints=input_fingerprints,
        build=core_build_override,
        expected_capability_digest=expected_capability_digest,
        require_in_process=True,
    )
    doc = dict(activation_mod.explain_activation(core_request))
    doc["authorization_granted"] = False
    doc["effects_occurred"] = False
    return ReviewActivationOutcome(
        effective_mode=str(doc["effective_mode"]),
        status=str(doc["status"]),
        reason_code=str(doc["reason_code"]),
        exit_code=int(doc["exit_code"]),
        core_imported=True,
        explanation=doc,
        review_build=review_build,
    )


def resolve_managed_audit_index(
    *,
    repo_root: Path,
    repo_id: str,
    commit: str,
    tree: str,
    policy_digest: str,
    allowed_paths: Sequence[str],
    trust_domain: str,
    cache_parent: Path | None,
    workspace_root: Path | None = None,
    preview: bool = False,
    no_cache: bool = False,
    allow_refresh: bool = False,
    base_commit: str | None = None,
    base_tree: str | None = None,
    revoked: bool = False,
    role: str = "review-audit",
    require_complete: bool = False,
) -> dict[str, Any]:
    """Resolve an authorized Core managed local index for architecture-audit."""
    try:
        index_mod = importlib.import_module("sensei_core.knowledge.index")
        managed_mod = importlib.import_module("sensei_core.knowledge.managed")
    except ImportError:
        return {
            "status": "hold",
            "outcome": "unsupported",
            "reason_code": "core_absent",
            "cache_decision": "none",
            "effects_occurred": False,
        }

    mgr = managed_mod.ManagedIndex(
        cache_parent=cache_parent,
        workspace_root=workspace_root,
    )
    grant = index_mod.Grant(
        trust_domain=trust_domain,
        repository_id=repo_id,
        policy_digest=policy_digest,
        paths=tuple(sorted(set(allowed_paths))),
    )
    scope = managed_mod.ManagedScope(
        repository=repo_root,
        commit=commit,
        tree=tree,
        grant=grant,
        role=role,
        revoked=revoked,
    )
    result = mgr.resolve(
        scope,
        preview=preview,
        no_cache=no_cache,
        allow_refresh=allow_refresh,
        base_commit=base_commit,
        base_tree=base_tree,
        require_complete=require_complete,
    )
    return {
        "status": result.status,
        "outcome": result.outcome,
        "reason_code": result.reason_code,
        "cache_decision": result.cache_decision,
        "graph_digest": result.graph_digest,
        "facts_digest": result.facts_digest,
        "partition_key": result.partition_key,
        "effects_occurred": bool(result.effects_occurred),
    }


def _extract_mandatory_and_unknown_coverage(
    q: Record, inv: Any, plan_doc: Record
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Return sorted mandatory audit files and unknown coverage gaps without effects."""
    mandatory: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    repo_id = str(q["repo_id"])
    for rel_path in sorted(inv.files):
        key = (repo_id, rel_path)
        if key not in seen:
            seen.add(key)
            mandatory.append({"repo": repo_id, "path": rel_path})
    baseline = q.get("baseline") or {}
    for rule in baseline.get("rules", []):
        if rule.get("kind") == "retry_amplification":
            for hop in rule.get("retry_policy", {}).get("path", []):
                key = (str(hop["repo_id"]), str(hop["module"]))
                if key not in seen:
                    seen.add(key)
                    mandatory.append({"repo": key[0], "path": key[1]})
    unknown_gaps = list(plan_doc.get("gaps", ()))
    return mandatory, unknown_gaps


def run_architecture_audit_with_activation(
    *,
    request: Record | None,
    approved_baseline: str | None,
    roots: Mapping[str, Path],
    options: CoreActivationOptions,
    max_bytes: int = 262144,
    knowledge_snapshot: Path | None = None,
    knowledge_grant: Path | None = None,
    impact_base: str | None = None,
    impact_base_tree: str | None = None,
    cache_path: Path | None = None,
    receipt_path: Path | None = None,
    managed_cache_parent: Path | None = None,
    managed_trust_domain: str | None = None,
    managed_no_cache: bool = False,
    managed_allow_refresh: bool = False,
    managed_revoked: bool = False,
    full: bool = False,
    review_hook_probe: Callable[[str], bool] | None = None,
    review_version_override: str | None = None,
    core_build_override: Any = None,
    project_restrictions: dict[str, Any] | None = None,
    allow_core_import: bool = True,
) -> dict[str, Any]:
    """Typed library entry point matching `review-sensei architecture-audit` modes."""
    fingerprints: list[tuple[str, str]] = []
    source_state = "unspecified"
    grant_state = "unspecified"
    coverage_state = "unknown"

    if request is not None:
        try:
            validate_request(request, approved_baseline)
            source_state = "verified"
            fingerprints.append(("request_digest", digest(request)))
            if request.get("baseline_digest"):
                fingerprints.append(
                    ("baseline_digest", str(request["baseline_digest"]))
                )
        except (ValueError, ReviewSenseiError, KeyError, TypeError):
            source_state = "stale"
            if not options.explain:
                raise ReviewInputError(
                    "architecture audit baseline or request pin validation failed",
                    diagnostic="audit_pin_mismatch",
                ) from None

    # Early explain returns redacted diagnostics with zero I/O or effects.
    if options.explain:
        outcome = resolve_review_activation(
            workflow="architecture-audit",
            options=options,
            route_class="offline",
            grant_state=grant_state,
            source_state=source_state,
            coverage=coverage_state,
            input_fingerprints=tuple(fingerprints),
            review_hook_probe=review_hook_probe,
            review_version_override=review_version_override,
            core_build_override=core_build_override,
            project_restrictions=project_restrictions,
            allow_core_import=allow_core_import,
        )
        record_read_only_export(
            boundary="core_enablement.explain", detail=outcome.reason_code
        )
        return {
            "kind": "explain",
            "exit_code": outcome.exit_code,
            "document": outcome.explanation,
            "grants_approval": False,
            "effects_occurred": False,
        }

    if request is None:
        raise ReviewInputError("architecture audit request is required")

    # Resolve Core activation mode and verify Core + Review compatibility first.
    activation = resolve_review_activation(
        workflow="architecture-audit",
        options=options,
        route_class="offline",
        grant_state="valid" if knowledge_grant is not None else "unspecified",
        source_state=source_state,
        coverage=coverage_state,
        cache_decision=(
            "no_cache"
            if managed_no_cache
            else ("cache" if managed_cache_parent is not None else "none")
        ),
        input_fingerprints=tuple(fingerprints),
        review_hook_probe=review_hook_probe,
        review_version_override=review_version_override,
        core_build_override=core_build_override,
        project_restrictions=project_restrictions,
        allow_core_import=allow_core_import,
    )
    if not activation.is_ready:
        return {
            "schema": (
                PREVIEW_SCHEMA if options.mode == "preview" else ENABLED_AUDIT_SCHEMA
            ),
            "kind": "hold",
            "mode": activation.effective_mode,
            "status": activation.status,
            "reason_code": activation.reason_code,
            "exit_code": activation.exit_code,
            "activation": activation.explanation,
            "grants_approval": False,
            "publication_authorized": False,
            "effects_occurred": False,
        }

    effective_mode = activation.effective_mode
    roots_dict = {key: Path(val) for key, val in roots.items()}

    # Validate subject root presence before claiming coverage.
    subject_id = str(request["repo_id"])
    if subject_id not in roots_dict or not roots_dict[subject_id].is_dir():
        return {
            "schema": (
                PREVIEW_SCHEMA if effective_mode == "preview" else ENABLED_AUDIT_SCHEMA
            ),
            "kind": "hold",
            "mode": effective_mode,
            "status": "hold",
            "reason_code": "unauthorized_or_missing_root",
            "exit_code": 2,
            "activation": activation.explanation,
            "grants_approval": False,
            "publication_authorized": False,
            "effects_occurred": False,
        }

    inv = inventory(request, roots_dict)

    # Optional offline snapshot impact verification.
    impact: Record | None = None
    knowledge_inputs = (
        knowledge_snapshot,
        knowledge_grant,
        impact_base,
        impact_base_tree,
    )
    if any(item is not None for item in knowledge_inputs):
        if not all(item is not None for item in knowledge_inputs):
            raise ReviewInputError(
                "impact requires knowledge_snapshot, knowledge_grant, impact_base, and impact_base_tree"
            )
        assert knowledge_snapshot is not None
        assert knowledge_grant is not None
        assert impact_base is not None
        assert impact_base_tree is not None
        native = native_impact(request, roots_dict, inv, impact_base, impact_base_tree)
        impact = audit_impact(
            request,
            native,
            read_snapshot_file(knowledge_snapshot),
            read_snapshot_grant(knowledge_grant),
            roots_dict,
        )
        if impact["status"] != "verified":
            return {
                "schema": (
                    PREVIEW_SCHEMA
                    if effective_mode == "preview"
                    else ENABLED_AUDIT_SCHEMA
                ),
                "kind": "hold",
                "mode": effective_mode,
                "status": "hold",
                "reason_code": str(impact.get("reason") or impact["status"]),
                "exit_code": 2,
                "activation": activation.explanation,
                "impact": impact,
                "grants_approval": False,
                "publication_authorized": False,
                "effects_occurred": False,
            }

    # Optional Core ManagedIndex resolution (cold/warm/incremental/no_cache/revoked/stale).
    managed_report: dict[str, Any] | None = None
    if effective_mode in ("preview", "enabled") and managed_trust_domain is not None:
        subject_pin = next(
            (pin for pin in request["snapshot"] if pin["repo_id"] == subject_id),
            None,
        )
        if subject_pin is None:
            return {
                "schema": (
                    PREVIEW_SCHEMA
                    if effective_mode == "preview"
                    else ENABLED_AUDIT_SCHEMA
                ),
                "kind": "hold",
                "mode": effective_mode,
                "status": "hold",
                "reason_code": "stale_source",
                "exit_code": 2,
                "activation": activation.explanation,
                "grants_approval": False,
                "publication_authorized": False,
                "effects_occurred": False,
            }
        allowed = (
            tuple(sorted(inv.files))
            if inv.files
            else tuple(request.get("paths", {}).get(subject_id, ()))
        )
        managed_report = resolve_managed_audit_index(
            repo_root=roots_dict[subject_id],
            repo_id=subject_id,
            commit=str(subject_pin["commit"]),
            tree=str(subject_pin["tree"]),
            policy_digest=str(request["baseline_digest"] or digest(request)),
            allowed_paths=allowed,
            trust_domain=managed_trust_domain,
            cache_parent=managed_cache_parent,
            preview=(effective_mode == "preview"),
            no_cache=managed_no_cache,
            allow_refresh=managed_allow_refresh,
            base_commit=impact_base,
            base_tree=impact_base_tree,
            revoked=managed_revoked,
        )
        if managed_report["status"] != "ok":
            return {
                "schema": (
                    PREVIEW_SCHEMA
                    if effective_mode == "preview"
                    else ENABLED_AUDIT_SCHEMA
                ),
                "kind": "hold",
                "mode": effective_mode,
                "status": "hold",
                "reason_code": str(managed_report["reason_code"]),
                "exit_code": 1,
                "activation": activation.explanation,
                "impact": impact,
                "managed_index": managed_report,
                "grants_approval": False,
                "publication_authorized": False,
                "effects_occurred": False,
            }

    # Preview mode: strictly read-only, zero provider calls, zero durable writes.
    if effective_mode == "preview":
        plan_doc = plan(request, inv, max_bytes)
        mandatory_files, unknown_coverage = _extract_mandatory_and_unknown_coverage(
            request, inv, plan_doc
        )
        missing_peers = [
            pin["repo_id"]
            for pin in request["snapshot"]
            if pin["repo_id"] not in roots_dict
            or not roots_dict[pin["repo_id"]].is_dir()
        ]
        preview_status = (
            "incomplete" if (missing_peers or unknown_coverage) else "ready"
        )
        record_read_only_export(
            boundary="core_enablement.preview", detail=preview_status
        )
        return {
            "schema": PREVIEW_SCHEMA,
            "kind": "preview",
            "mode": "preview",
            "status": preview_status,
            "exit_code": 0,
            "activation": activation.explanation,
            "impact": impact,
            "managed_index": managed_report,
            "plan": impact_plan_summary(plan_doc),
            "mandatory_files": mandatory_files,
            "missing_peers": sorted(missing_peers),
            "unknown_coverage": unknown_coverage,
            "grants_approval": False,
            "publication_authorized": False,
            "effects_occurred": False,
        }

    # Enabled or standalone: execute native independent source audit.
    force_full = (
        full
        or (impact is not None and bool(impact.get("gaps")))
        or (managed_report is not None and managed_report.get("outcome") == "partial")
    )
    report, receipt = run_incremental_audit(
        request,
        roots_dict,
        inv,
        Route(limit=0, budget=max_bytes),
        cache_path,
        force_full,
    )
    if receipt_path is not None:
        save_audit_receipt(receipt_path, receipt)

    return {
        "schema": (
            ENABLED_AUDIT_SCHEMA
            if effective_mode == "enabled"
            else "architecture-impact/v1"
        ),
        "kind": "audit",
        "mode": effective_mode,
        "status": "ready",
        "exit_code": 0,
        "activation": activation.explanation,
        "impact": impact,
        "managed_index": managed_report,
        "audit": audit_summary(report),
        "report": report,
        "native_run": receipt["run"],
        "grants_approval": False,
        "publication_authorized": False,
        "held_hosted_paths": [
            item["path"] for item in HELD_HOSTED_AND_PUBLICATION_PATHS
        ],
    }
