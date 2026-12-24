"""One private preview. Only the first recorded proposal intent can call Code."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from ..patches import MAX_PATCH_BYTES
from . import private
from .admission import Admission, refuse
from .contract import (
    Document,
    canonical,
    digest,
    open_proposal,
    seal_proposal,
    validate_result,
    validate_verification,
)
from .installed import sha
from .routing import CodeSelection


class CodeRuntime(Protocol):
    def invoke(
        self,
        action: str,
        *,
        root: Path,
        request_path: Path | None = None,
        key: str | None = None,
        read_only: bool = False,
        output: Path | None = None,
    ) -> Document: ...


@dataclass(frozen=True)
class PreviewResult:
    report: Document
    record: Path
    proposal: Document | None = field(default=None, repr=False)
    previewed_at: int | None = None


@dataclass(frozen=True)
class Session:
    """The authenticated subject and independently rechecked operator controls."""

    root: Path
    subject: Admission
    selection: CodeSelection
    runtime: CodeRuntime
    key: bytes = field(repr=False)
    control_sha256: str
    review_build_sha256: str
    code_build_sha256: str
    now: Callable[[], int]
    current: Callable[[], Admission]

    def recheck(self) -> None:
        if self.current() != self.subject:
            refuse("admission_changed")
        if self.now() >= min(
            self.subject.scope.expires_at, self.selection.grant.expires_at
        ):
            refuse("expired")

    @property
    def record(self) -> Path:
        # Another event, actor or profile cannot resubmit this finding just
        # by changing the request key. The operator enrolls one durable root.
        s = self.subject.scope
        return (
            self.root
            / "records"
            / digest(
                {
                    "repository": s.repository_id,
                    "pr": s.pull_request,
                    "head": s.head_sha,
                    "finding": s.finding_id,
                }
            )
        )


def _start(s: Session, request: Document, *, inspect: bool) -> None:
    root = s.record
    private.directory(root.parent)
    intent = {
        "schema": "sensei.autofix-intent/1",
        "request_sha256": digest(request),
        "control_sha256": s.control_sha256,
        "operation_key": request["operation_key"],
    }
    owner = s.root / (root.name + ".owner")
    sealed = s.root / (root.name + ".sealed")
    if not private.exists(root):
        if inspect or private.exists(owner) or private.exists(sealed):
            refuse("preview_missing")
        private.record(owner, s.key, intent)
        root.mkdir(mode=0o700)
        private.sync_directory(root.parent)
        private.record(root / "intent.json", s.key, intent)
        private.create(root / "request.json", canonical(request))
    private.directory(root)
    if not private.exists(owner) or private.reopen(owner, s.key) != intent:
        refuse("subject_already_bound")
    if private.exists(sealed):
        if not private.exists(root / "proposal.patch"):
            refuse("patch_missing")
        if any(
            not private.exists(root / name)
            for name in (
                "intent.json",
                "request.json",
                "baseline.intent",
                "propose.intent",
                "verify.intent",
                "proposal.json",
                "ready.json",
            )
        ):
            refuse("preview_unconfirmed")
    if private.reopen(root / "intent.json", s.key) != intent:
        refuse("subject_already_bound")
    if private.read(root / "request.json") != canonical(request):
        refuse("request_changed")


def _observe(s: Session, request: Document, action: str, *, inspect: bool) -> Document:
    marker = s.record / (action + ".intent")
    intent = {
        "phase": action,
        "request_sha256": digest(request),
        "control_sha256": s.control_sha256,
    }
    previous = private.exists(marker)
    if not previous:
        if inspect or any(
            private.exists(s.record / name)
            for name in {
                "baseline": ("propose.intent", "verify.intent", "proposal.json"),
                "propose": ("verify.intent", "proposal.json"),
                "verify": ("proposal.json",),
            }[action]
        ):
            refuse("intent_missing")
        if action in ("propose", "verify"):
            s.recheck()
        private.record(marker, s.key, intent)
    elif private.reopen(marker, s.key) != intent:
        refuse("intent_changed")
    # A timeout, lost acknowledgement or duplicate delivery only observes the
    # already-fenced operation. Missing proof is never permission to retry.
    recover = action == "propose" and previous
    data = s.runtime.invoke(
        "read" if recover else action,
        root=s.root,
        request_path=s.record / "request.json",
        key=request["operation_key"],
        read_only=previous and not recover,
    )
    if action == "propose":
        validate_result(data, request, now=s.now())
        route = data["provenance"]
        if data["state"] == "proposal_ready" and (
            route["version"] != s.selection.version
            or route["backend"] != s.selection.backend
            or route["effort"] != s.selection.effort
            or route["reported_model"] not in (None, s.selection.identity.model)
            or route["effective_effort"] not in (None, s.selection.effort)
        ):
            refuse("observed_route_changed")
    else:
        validate_verification(data, request, now=s.now())
        if (action == "baseline") != (data["run_id"] is None):
            refuse("verification_phase_changed")
    return data


def _report(
    s: Session,
    request: Document,
    *,
    state: str,
    reason: str | None,
    baseline: Document,
    result: Document | None = None,
    verification: Document | None = None,
    proposal: Document | None = None,
) -> Document:
    route = s.selection
    usage = result["provenance"] if result else None
    return {
        "schema": "sensei.autofix-preview/1",
        "state": state,
        "reason": reason,
        "repository": request["repository"],
        "pull_request": request["pull_request"],
        "head_sha": request["head_sha"],
        "head_ref": request["head_ref"],
        "review_id": request["review_id"],
        "finding_id": request["finding_id"],
        "result_sha256": request["result_sha256"],
        "operation_key": request["operation_key"],
        "request_sha256": digest(request),
        "paths": [f["path"] for f in request["files"]],
        "before": baseline["baseline"],
        "after": verification["candidate"] if verification else None,
        "tested_tree": verification["tree_sha"] if verification else None,
        "verification_digest": verification["digest"] if verification else None,
        "proposal_digest": proposal["proposal_digest"] if proposal else None,
        "patch_sha256": result["patch_sha256"] if proposal and result else None,
        "run_id": result["run_id"] if result else None,
        "code": {
            "provider": route.identity.provider,
            "model": route.identity.model,
            "effort": route.effort,
            "backend": route.backend,
            "platform": route.grant.platform,
            "configuration_sha256": route.identity.configuration_sha256,
            "execution": route.grant.execution,
            "inference": route.grant.inference,
            "version": route.version,
            "observed": usage,
            "independently_verified_model": None,
            "cost": None,
        },
        "review_build_sha256": s.review_build_sha256,
        "code_build_sha256": s.code_build_sha256,
        "qualification": "synthetic"
        if route.grant.authentication == "synthetic"
        else "operator",
        "limits": [
            "data-only-json-fields",
            "no-candidate-code-execution",
            "no-live-qualification-claim",
        ],
        "github_writes": 0,
        "published": False,
        "approved": False,
    }


def read_patch(record: Path, expected_sha256: str) -> bytes:
    """Recheck the private bytes at each use, including the final inspection copy."""
    try:
        patch = private.read(record / "proposal.patch", maximum=MAX_PATCH_BYTES)
    except FileNotFoundError:
        refuse("patch_missing")
    if sha(patch) != expected_sha256:
        refuse("patch_changed")
    return patch


def _ready(
    s: Session,
    request: Document,
    result: Document,
    baseline: Document,
    verification: Document,
    expected: str | None,
) -> PreviewResult:
    target = s.record / "proposal.patch"
    manifest = s.record / "proposal.json"
    ready = s.record / "ready.json"
    export = not private.exists(target)
    if export and (
        expected is not None or private.exists(manifest) or private.exists(ready)
    ):
        refuse("patch_missing")
    s.recheck()
    if export:
        exported = s.runtime.invoke(
            "read",
            root=s.root,
            request_path=s.record / "request.json",
            key=request["operation_key"],
            output=target,
        )
        if canonical(exported) != canonical(result):
            refuse("export_changed")
    patch = read_patch(s.record, result["patch_sha256"])
    material: Document = dict(
        key=s.key,
        request=request,
        result=result,
        baseline=baseline,
        verification=verification,
        patch=patch,
        review_build_sha256=s.review_build_sha256,
        code_build_sha256=s.code_build_sha256,
        now=s.now(),
    )
    sealed = s.root / (s.record.name + ".sealed")
    if private.exists(ready):
        previous = private.reopen(ready, s.key)
        if not private.exists(sealed) or private.reopen(sealed, s.key) != previous:
            refuse("preview_unconfirmed")
        if (
            set(previous) != {"previewed_at", "proposal_digest", "operation_key"}
            or type(previous["previewed_at"]) is not int
            or previous["previewed_at"] > s.now()
            or request["operation_key"] != previous["operation_key"]
            or (expected is not None and expected != previous["proposal_digest"])
        ):
            refuse("wrong_proposal")
        proposal = open_proposal(
            private.read(manifest),
            expected_digest=previous["proposal_digest"],
            **material,
        )
        at = previous["previewed_at"]
    else:
        if expected is not None or private.exists(manifest) or private.exists(sealed):
            refuse("preview_unconfirmed")
        # The export may have outlived a permission, policy or head change.
        s.recheck()
        proposal = seal_proposal(**material)
        at = s.now()
        proof = {
            "operation_key": request["operation_key"],
            "previewed_at": at,
            "proposal_digest": proposal["proposal_digest"],
        }
        private.record(sealed, s.key, proof)
        private.create(manifest, canonical(proposal))
        private.record(ready, s.key, proof)
    s.recheck()
    return PreviewResult(
        _report(
            s,
            request,
            state="preview_ready",
            reason=None,
            baseline=baseline,
            result=result,
            verification=verification,
            proposal=proposal,
        ),
        s.record,
        proposal,
        at,
    )


def preview(s: Session, *, expected: str | None = None) -> PreviewResult:
    """Called under the operator lock. An expected digest permits observation only."""
    if expected is not None and (
        type(expected) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected)
    ):
        refuse("wrong_proposal")
    s.recheck()
    request = s.subject.request(s.selection.identity, now=s.now())
    inspect = expected is not None
    _start(s, request, inspect=inspect)
    baseline = _observe(s, request, "baseline", inspect=inspect)
    if baseline["status"] != "reproduced":
        if inspect or private.exists(s.record / "propose.intent"):
            refuse("baseline_changed")
        s.recheck()
        return PreviewResult(
            _report(
                s,
                request,
                state="disputed" if baseline["status"] == "disputed" else "unverified",
                reason=baseline["baseline"]["reason"],
                baseline=baseline,
            ),
            s.record,
        )
    result = _observe(s, request, "propose", inspect=inspect)
    if result["state"] != "proposal_ready":
        if inspect or private.exists(s.record / "verify.intent"):
            refuse("native_evidence_changed")
        s.recheck()
        return PreviewResult(
            _report(
                s,
                request,
                state=result["state"],
                reason=result["reason"],
                baseline=baseline,
                result=result,
            ),
            s.record,
        )
    verification = _observe(s, request, "verify", inspect=inspect)
    if any(
        verification[k] != baseline[k] for k in ("baseline", "environment_sha256")
    ) or any(verification[k] != result[k] for k in ("run_id", "patch_sha256")):
        refuse("verification_changed")
    if verification["status"] != "verified":
        if inspect or private.exists(s.record / "ready.json"):
            refuse("verification_changed")
        s.recheck()
        return PreviewResult(
            _report(
                s,
                request,
                state="unverified",
                reason=verification["candidate"]["reason"],
                baseline=baseline,
                result=result,
                verification=verification,
            ),
            s.record,
        )
    return _ready(s, request, result, baseline, verification, expected)
