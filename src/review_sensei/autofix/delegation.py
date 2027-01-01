"""One pre-authorized issue comment. A delegated proposal has no inspection event."""

from __future__ import annotations

from dataclasses import dataclass

from .admission import Admission, CodeIdentity, refuse
from .contract import Document, canonical, digest
from .publish import (
    PublisherEnrollment,
    _authenticated,
    _check_installation,
    _current,
    _hex,
    _invoke_authenticated,
    _positive,
    _proposal,
    _seal,
    _target,
    _time_fields,
)

_RECORD = b"reviewsensei:autofix-delegation:v1\0"
_HANDOFF = b"reviewsensei:autofix-publish-delegated:v1\0"
_SCHEMA = "sensei.autofix-publish-delegated/1"


@dataclass(frozen=True, repr=False)
class DelegationPolicy:
    """Owner-verified evidence pins. A triggering comment may supply none of them."""

    key: bytes
    owner_opt_in_sha256: str
    accepted_design_sha256: str
    qualification_sha256: str
    repository_id: int
    policy_sha256: str
    actor_id: int
    review_build_sha256: str
    code_build_sha256: str
    publisher_id: int
    expires_at: int
    opted_in_at: int
    enabled: bool = False
    qualification: str = "synthetic"

    def check_key(self, enrollment: PublisherEnrollment) -> None:
        if (
            type(self.key) is not bytes
            or not 32 <= len(self.key) <= 64
            or self.key
            in (
                enrollment.proposal_key,
                enrollment.authorization_key,
                enrollment.receipt_key,
            )
        ):
            refuse("delegation_unavailable")


def _record(
    enrollment: PublisherEnrollment,
    policy: DelegationPolicy,
    request: Document,
    confirmed_at: int,
    now: int,
) -> Document:
    enrollment.validate(now=now, read_only=False)
    policy.check_key(enrollment)
    approvals = (
        policy.owner_opt_in_sha256,
        policy.accepted_design_sha256,
        policy.qualification_sha256,
    )
    if (
        policy.enabled is not True
        or enrollment.route != "hosted"
        or policy.qualification != enrollment.qualification
        or not all(_hex(pin) and pin != "0" * 64 for pin in approvals)
        or len(set(approvals)) != len(approvals)
        or not all(
            _positive(value)
            for value in (
                policy.repository_id,
                policy.actor_id,
                policy.publisher_id,
                policy.expires_at,
                policy.opted_in_at,
                confirmed_at,
            )
        )
        or not policy.opted_in_at < confirmed_at <= now
        or now >= policy.expires_at
        or request["source_kind"] != "issue_comment"
        or not _positive(request["source_id"])
        or request["repository_id"] != request["head_repository_id"]
        or policy.repository_id != request["repository_id"]
        or policy.actor_id != request["actor_id"]
        or policy.policy_sha256 != request["policy_sha256"]
        or policy.publisher_id != enrollment.publisher_id
        or policy.review_build_sha256 != enrollment.review_build_sha256
        or policy.code_build_sha256 != enrollment.code_build_sha256
    ):
        refuse("delegation_ineligible")
    body = {
        "schema": "sensei.autofix-delegation/1",
        "request": request,
        "confirmed_at": confirmed_at,
        "expires_at": min(
            request["expires_at"], enrollment.expires_at, policy.expires_at
        ),
        "owner_opt_in_sha256": policy.owner_opt_in_sha256,
        "accepted_design_sha256": policy.accepted_design_sha256,
        "qualification_sha256": policy.qualification_sha256,
        "review_build_sha256": policy.review_build_sha256,
        "code_build_sha256": policy.code_build_sha256,
        "executable_sha256": enrollment.executable_sha256,
        "qualification": enrollment.qualification,
        "route": enrollment.route,
        "publisher_id": enrollment.publisher_id,
        "committer_id": enrollment.committer_id,
        "signature_required": enrollment.signature_required,
        "dco_required": enrollment.dco_required,
        "coauthor_id": enrollment.coauthor_id,
        "effects": ["propose", "publish"],
    }
    return _seal(body, policy.key, _RECORD)


def begin_delegation(
    *,
    enrollment: PublisherEnrollment,
    policy: DelegationPolicy,
    admission: Admission,
    route: CodeIdentity,
    confirmed_at: int,
    now: int,
) -> Document:
    """Persist this once before the keyed proposal submission, after live human admission."""
    if admission.scope.mode != "apply":
        refuse("delegation_disabled")
    request = admission.request(route, now=now)
    record = _record(enrollment, policy, request, confirmed_at, now)
    try:
        _check_installation(enrollment)
    except (OSError, RuntimeError, ValueError):
        pass
    else:
        return record
    refuse("delegation_publisher_unavailable")


def _handoff(
    enrollment: PublisherEnrollment,
    proposal: Document,
    times: Document,
    delegation_sha256: str,
    qualification_sha256: str,
) -> Document:
    request = proposal["body"]["request"]
    if (
        enrollment.route != "hosted"
        or request["source_kind"] != "issue_comment"
        or not _positive(request["source_id"])
        or not _hex(delegation_sha256)
        or not _hex(qualification_sha256)
    ):
        refuse("delegation_mismatch")
    return (
        _target(proposal, enrollment)
        | times
        | {
            "schema": _SCHEMA,
            "source_kind": "delegated_issue_comment",
            "source_id": request["source_id"],
            "source_sha256": request["source_sha256"],
            "actor_id": request["actor_id"],
            "delegation_sha256": delegation_sha256,
            "qualification_sha256": qualification_sha256,
        }
    )


def bind_delegation(
    *,
    enrollment: PublisherEnrollment,
    policy: DelegationPolicy,
    admission: Admission,
    delegation: Document,
    proposal: Document,
    now: int,
) -> Document:
    """After independent checking, require the exact original event and freshly reread subject."""
    policy.check_key(enrollment)
    original = _authenticated(delegation, policy.key, _RECORD)
    request = _proposal(enrollment, proposal, now=now, read_only=False)
    if admission.scope.mode != "apply" or canonical(request) != canonical(
        _current(admission, request, now)
    ):
        refuse("delegation_admission_changed")
    record = _record(enrollment, policy, request, original.get("confirmed_at", 0), now)
    if canonical(record) != canonical(delegation):
        refuse("delegation_changed")
    times = {k: original[k] for k in ("confirmed_at", "expires_at")}
    body = _handoff(
        enrollment, proposal, times, digest(delegation), policy.qualification_sha256
    )
    return _seal(body, policy.key, _HANDOFF)


def validated_delegated_request(
    *,
    enrollment: PublisherEnrollment,
    policy: DelegationPolicy,
    authorization: Document,
    proposal: Document,
    read_only: bool,
    now: int,
) -> Document:
    """Return the authenticated request without contacting the publisher."""
    request = _proposal(enrollment, proposal, now=now, read_only=read_only)
    policy.check_key(enrollment)
    auth = _authenticated(authorization, policy.key, _HANDOFF)
    times = _time_fields(auth, request, enrollment, now, read_only)
    if read_only:
        delegation_hash = auth.get("delegation_sha256", "")
        qualification = auth.get("qualification_sha256", "")
    else:
        record = _record(enrollment, policy, request, times["confirmed_at"], now)
        if record["body"]["expires_at"] != times["expires_at"]:
            refuse("delegation_changed")
        delegation_hash = digest(record)
        qualification = policy.qualification_sha256
    if canonical(auth) != canonical(
        _handoff(enrollment, proposal, times, delegation_hash, qualification)
    ):
        refuse("delegation_mismatch")
    return request


def invoke_delegated(
    *,
    enrollment: PublisherEnrollment,
    policy: DelegationPolicy,
    authorization: Document,
    proposal: Document,
    read_only: bool,
    now: int,
) -> Document:
    """A revoked policy stops new sends. Its original role key can still reconcile an old send."""
    validated_delegated_request(
        enrollment=enrollment,
        policy=policy,
        authorization=authorization,
        proposal=proposal,
        read_only=read_only,
        now=now,
    )
    return _invoke_authenticated(enrollment, authorization, proposal, read_only, now)
