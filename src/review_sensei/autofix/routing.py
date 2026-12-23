"""Resolve Code only for an enrolled operation, with no provider or credential discovery."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass

from ..errors import ReviewInputError
from ..role_routing import AutofixConfiguration
from ..schemas import validate_public_document
from .admission import CodeIdentity, refuse
from .contract import Document, canonical

_PROVIDER_NAMES = ("codex", "claude-code", "antigravity")
# A common Review profile selects only a matching Code transport. It never
# supplies a model, credential, URL, or an implicit harness preference.
_SHARED = {"ollama-cloud": "cloud-ollama", "ollama-local": "local-ollama"}
_TRANSPORTS = {
    ("codex", "native-chatgpt"): ("existing-native-account", "remote"),
    ("claude-code", "anthropic"): ("existing-account", "remote"),
    ("claude-code", "ollama-cloud"): ("existing-ollama-account", "remote"),
    ("claude-code", "ollama-local"): ("local-runtime", "local"),
}


@dataclass(frozen=True)
class CodeGrant:
    """Trusted operator evidence scoped to one exact native profile and host.

    The capability listing alone cannot observe credentials, egress authority
    or the effective inference location. Never read an account file here.
    """

    configuration_sha256: str
    platform: str
    execution: str
    authentication: str
    inference: str
    context: str
    egress_allowed: bool
    qualified: bool
    expires_at: int
    attempt_seconds: int
    max_proposal_bytes: int


@dataclass(frozen=True)
class CodeSelection:
    identity: CodeIdentity
    backend: str | None
    effort: str
    version: str
    selection: str
    grant: CodeGrant

    def diagnostic(self, request: AutofixConfiguration) -> Document:
        return {
            "role": "code",
            "requested": request.requested(),
            "selected_by": self.selection,
            **asdict(self.identity),
            "backend": self.backend,
            "effort": self.effort,
            "execution": self.grant.execution,
            "inference": self.grant.inference,
            "platform": self.grant.platform,
            "authentication": self.grant.authentication,
            "context": self.grant.context,
            "version": self.version,
            "eligible": True,
            "qualification": "synthetic"
            if self.grant.authentication == "synthetic"
            else "operator",
            "independently_verified_model": None,
            "reported_model": None,
            "usage": None,
            "cost": None,
            "controller_submissions": 0,
            "constraints": {
                "attempt_seconds": self.grant.attempt_seconds,
                "max_proposal_bytes": self.grant.max_proposal_bytes,
                "max_controller_submissions": 1,
                "max_prompt_bytes": 1048576,
            },
        }


def _profiles(caps: Document, *, version: str, platform: str) -> list[Document]:
    # An incompatible envelope takes precedence over errors inside its profiles.
    if (
        type(caps) is not dict
        or caps.keys()
        != {"schema", "version", "platform", "default_provider", "profiles"}
        or caps["schema"] != "sensei.autofix-capabilities/1"
        or caps["version"] != version
        or platform not in ("darwin", "linux")
        or caps["platform"] != platform
        or type(caps["profiles"]) is not list
        or caps["default_provider"] not in (None, *_PROVIDER_NAMES)
    ):
        refuse("code_runtime_incompatible")
    try:
        canonical(caps)
        validate_public_document(caps, "autofix-capabilities")
    except ReviewInputError:
        refuse("code_capabilities_invalid")
    seen = set()
    for row in caps["profiles"]:
        if (
            row["provider"] in seen
            or not re.fullmatch(r"[a-f0-9]{64}", row["configuration_sha256"])
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,159}", row["model"])
            or row["effort"] is not None
            and not re.fullmatch(r"[a-z0-9_-]{1,40}", row["effort"])
        ):
            refuse("code_capabilities_invalid")
        seen.add(row["provider"])
    rows: list[Document] = caps["profiles"]
    return rows


def _select(
    cfg: AutofixConfiguration, caps: Document, rows: list[Document]
) -> tuple[str, Document]:
    if cfg.profile is not None:
        origin, target = "code-override", cfg.profile
    elif caps["default_provider"] is not None:
        origin, target = "code-default", caps["default_provider"]
    elif cfg.shared_profile is not None:
        origin, target = "shared-profile", cfg.shared_profile
    else:
        origin, target = "sole-profile", None
    possible = [
        p
        for p in rows
        if target is None
        or target == p["provider"]
        or target == _SHARED.get(p["backend"])
    ]
    if not possible:
        refuse("code_profile_not_configured")
    if len(possible) != 1:
        refuse("choose_routing_code_profile")
    row = possible[0]
    if row["effort"] is None:
        refuse("code_effort_unsupported")
    if not row["keyed"] or not row["available"]:
        refuse("check_configured_code_runtime")
    if cfg.model is not None and row["model"] != cfg.model:
        refuse("configure_selected_code_model")
    return origin, row


def _transport(row: Document, *, synthetic: bool) -> tuple[str, str]:
    # Keyed means the owner can reconcile an operation. Both routes require it.
    if synthetic is True:
        if (
            row["provider"] != "codex"
            or row["model"] != "synthetic-model"
            or row["backend"] is not None
            or row["context"] != "native-only"
            or row["effort"] != "high"
        ):
            refuse("expected_synthetic_profile")
        return ("synthetic", "local")
    transport = _TRANSPORTS.get((row["provider"], row["backend"]))
    if transport is None:
        refuse("code_transport_unqualified")
    return transport


def resolve_code(
    cfg: AutofixConfiguration,
    *,
    capabilities: Callable[[], Document],
    authorize: Callable[[CodeIdentity], CodeGrant],
    version: str,
    platform: str,
    execution: str,
    now: int,
    synthetic: bool = False,
) -> CodeSelection:
    """Resolve one keyed owner. No retry, model substitution or ambient credential reads."""
    if cfg.enabled is not True:
        refuse("disabled")
    if type(synthetic) is not bool:
        refuse("code_transport_unqualified")
    caps = capabilities()
    origin, row = _select(
        cfg, caps, _profiles(caps, version=version, platform=platform)
    )
    identity = CodeIdentity(row["provider"], row["model"], row["configuration_sha256"])
    transport = _transport(row, synthetic=synthetic)
    grant = authorize(identity)
    if (
        type(grant) is not CodeGrant
        or grant.configuration_sha256 != identity.configuration_sha256
        or grant.platform != platform
        or execution not in ("local", "hosted")
        or grant.execution != execution
        or grant.qualified is not True
        or grant.context != row["context"]
        or type(grant.expires_at) is not int
        or grant.expires_at <= now
        or type(grant.egress_allowed) is not bool
        or any(
            type(n) is not int or n <= 0
            for n in (grant.attempt_seconds, grant.max_proposal_bytes)
        )
    ):
        refuse("check_code_qualification")
    if (grant.authentication, grant.inference) != transport:
        refuse("check_code_authentication_and_origin")
    if synthetic and grant.egress_allowed:
        refuse("synthetic_egress_forbidden")
    if grant.inference == "remote" and not grant.egress_allowed:
        refuse("code_egress_denied")
    return CodeSelection(
        identity, row["backend"], row["effort"], version, origin, grant
    )
