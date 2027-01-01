"""Inspect the local Review operator's publication pins and the publisher's acknowledgement.

This module never opens a file in publisher State. Only the separate Code
controller can authenticate a grant and verified postimages or perform a write.
"""

from __future__ import annotations

import hmac
import os
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path

from review_sensei.autofix import private
from review_sensei.autofix.admission import RepairScope, refuse
from review_sensei.autofix.contract import Document, canonical, digest, parse_document
from review_sensei.autofix.installed import sha, verify_build
from review_sensei.autofix.publish import (
    _AUTH,
    _AUTH_DOMAIN,
    PublisherEnrollment,
    _authenticated,
    _check_installation,
    _explicit_source,
    _hex,
    _positive,
    _proposal,
    _target,
    _time_fields,
)
from review_sensei.errors import ReviewInputError, ReviewSenseiError

from .autofix_enrollment import clock, load_enrollment

# Keep ordinary explicit recovery independent of the optional delegation module.
DELEGATED_SCHEMA = "sensei.autofix-publish-delegated/1"

_FIELDS = {
    "schema",
    "enabled",
    "enrollment_sha256",
    "executable",
    "executable_sha256",
    "state_dir",
    "route",
    "qualification",
    "publisher_id",
    "committer_id",
    "signature_required",
    "dco_required",
    "coauthor_id",
    "expires_at",
    "max_preflight_age_seconds",
    "proposal_key_sha256",
    "authorization_key_sha256",
    "receipt_key_sha256",
}
_ERRORS = (
    OSError,
    KeyError,
    AttributeError,
    TypeError,
    ValueError,
    RuntimeError,
    ReviewSenseiError,
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
)
_KEY_DOMAIN = b"codesensei:autofix-publisher-ready-key:v1\0"
_READY_DOMAIN = b"codesensei:autofix-publisher-ready:v1\0"


@dataclass(frozen=True, repr=False, kw_only=True)
class PinnedPublisher(PublisherEnrollment):
    """Role fingerprints checked against the publisher enrollment at load time."""

    authorization_key_sha256: str
    receipt_key_sha256: str


@dataclass(frozen=True, repr=False, kw_only=True)
class _Registration(PinnedPublisher):
    root: Path
    control_sha256: str
    scope: RepairScope
    code_configuration_sha256: str
    max_age: int
    read_only: bool


def _absolute(value: object) -> Path:
    if (
        type(value) is not str
        or not Path(value).is_absolute()
        or ".." in Path(value).parts
    ):
        refuse("invalid_publisher_path")
    return Path(value)


def _check_layout(
    root: Path, inventory: Document, control: Document
) -> tuple[Path, Path]:
    code = inventory["code"]
    tool = _absolute(control["executable"])
    state = private.directory(_absolute(control["state_dir"]))
    if tool.name != "code-sensei" or tool.parent.name != "bin":
        refuse("publisher_installation_untrusted")
    venv = private.directory(tool.parent.parent, private=False)
    # Never inspect a wheel, launcher or credential path within this State.
    private.separate(root, state, venv)
    source = _absolute(code["repository"])
    provider = _absolute(code["state"])
    if code["home"] is not None:
        private.separate(root, state, venv, _absolute(code["home"]))
    for location in (source, provider):
        private.separate(root, state, venv, location)
    for path in (
        _absolute(code["wheel"]),
        _absolute(inventory["review_wheel"]),
        _absolute(inventory["github_wheel"]),
        _absolute(code["executable"]),
    ):
        private.separate(path, state, source, provider)
        if path.resolve(strict=False) != path:
            refuse("publisher_installation_untrusted")
    return tool, state


def _installed(owner: _Registration, code: Document) -> None:
    tool = owner.executable
    _check_installation(owner)
    venv = tool.parent.parent
    for directory in (venv, tool.parent):
        info = private.directory(directory, private=False).stat()
        if info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022:
            refuse("publisher_installation_untrusted")
    locations = list((venv / "lib").glob("python*/site-packages/code_sensei"))
    if (
        sys.platform not in ("linux", "darwin")
        or code["version"] != "0.1.0a1"
        or len(locations) != 1
        or locations[0].is_symlink()
        or not (locations[0] / "autofix_publish.py").is_file()
        or not (locations[0] / "autofix_publish_control.py").is_file()
        or sha(private.read(tool, private=False)) != owner.executable_sha256
    ):
        refuse("publisher_installation_untrusted")
    verify_build(
        locations[0].parent,
        "code_sensei",
        _absolute(code["wheel"]),
        owner.code_build_sha256,
    )


_QUALIFICATION_PAIRS = {
    "synthetic": "synthetic",
    "operator": "live",
}


def require_hosted_controller(
    root: Path, *, expected_qualification: str | None = None
) -> str:
    """Validate a hosted enrollment and matching publisher control before opening keys.

    Returns the verified enrollment qualification ("synthetic" or "operator").
    """
    if (
        expected_qualification is not None
        and expected_qualification not in _QUALIFICATION_PAIRS
    ):
        refuse("wrong_execution_environment")
    try:
        private.directory(root)
        inventory = parse_document(private.read(root / "enrollment.json"))
        folder = private.directory(root / "publisher")
        control = parse_document(private.read(folder / "control.json"))
        qualification = inventory["qualification"]
        if (
            inventory["schema"] == "sensei.autofix-enrollment/1"
            and control["schema"] == "sensei.autofix-publisher-control/1"
            and qualification in _QUALIFICATION_PAIRS
            and (
                expected_qualification is None
                or qualification == expected_qualification
            )
            and control["qualification"] == _QUALIFICATION_PAIRS[qualification]
            and inventory["grant"]["execution"] == control["route"] == "hosted"
            and control["enrollment_sha256"] == digest(inventory)
            and (
                (
                    qualification == "synthetic"
                    and _hex(inventory["fixture_sha256"])
                    and inventory["grant"]["authentication"] == "synthetic"
                    and inventory["code"]["home"] is None
                )
                or (
                    qualification == "operator"
                    and inventory["fixture_sha256"] is None
                    and inventory["grant"]["authentication"] != "synthetic"
                    and type(inventory["code"]["home"]) is str
                    and Path(inventory["code"]["home"]).is_absolute()
                    and ".." not in Path(inventory["code"]["home"]).parts
                )
            )
        ):
            return qualification
    except _ERRORS:
        pass
    refuse("wrong_execution_environment")


def require_hosted_fixture(root: Path) -> None:
    """Reject other routes before opening keys, including on receipt replay."""
    require_hosted_controller(root, expected_qualification="synthetic")


def _load(root: Path, *, read_only: bool, now: int) -> _Registration:
    private.directory(root)
    folder = private.directory(root / "publisher")
    control = parse_document(private.read(folder / "control.json"))
    inventory = parse_document(private.read(root / "enrollment.json"))
    if (
        set(control) != _FIELDS
        or control["schema"] != "sensei.autofix-publisher-control/1"
        or inventory["schema"] != "sensei.autofix-enrollment/1"
        or control["enrollment_sha256"] != digest(inventory)
        or type(control["enabled"]) is not bool
        or type(read_only) is not bool
        or not _positive(control["max_preflight_age_seconds"])
        or (inventory["qualification"], control["qualification"])
        not in (
            ("synthetic", "synthetic"),
            ("operator", "live"),
        )
    ):
        refuse("publisher_disabled")
    if not read_only and not control["enabled"]:
        refuse("publisher_control_disabled")
    tool, state = _check_layout(root, inventory, control)
    keys = {
        "proposal": private.read(root / "seal.key", maximum=32),
        "authorization": private.read(folder / "authorization.key", maximum=64),
        "receipt": private.read(folder / "receipt.key", maximum=64),
    }
    if any(sha(value) != control[role + "_key_sha256"] for role, value in keys.items()):
        refuse("publisher_key_changed")
    scope = inventory["scope"]
    owner = _Registration(
        root=root,
        scope=RepairScope(**(scope | {"reads": tuple(scope["reads"])})),
        code_configuration_sha256=inventory["grant"]["configuration_sha256"],
        read_only=read_only,
        control_sha256=digest(control),
        max_age=control["max_preflight_age_seconds"],
        enabled=control["enabled"] and not read_only,
        executable=tool,
        executable_sha256=control["executable_sha256"],
        state_dir=state,
        route=control["route"],
        qualification=control["qualification"],
        review_build_sha256=inventory["review_build_sha256"],
        code_build_sha256=inventory["code"]["build_sha256"],
        publisher_id=control["publisher_id"],
        committer_id=control["committer_id"],
        proposal_key=keys["proposal"],
        authorization_key=keys["authorization"],
        receipt_key=keys["receipt"],
        authorization_key_sha256=control["authorization_key_sha256"],
        receipt_key_sha256=control["receipt_key_sha256"],
        expires_at=control["expires_at"],
        signature_required=control["signature_required"],
        dco_required=control["dco_required"],
        coauthor_id=control["coauthor_id"],
    )
    owner.validate(now=now, read_only=read_only)
    _installed(owner, inventory["code"])
    if not read_only:
        # Reopen the enabled enrollment after installation checks. A concurrent
        # inventory change must hold even when the scope itself stayed the same.
        active = load_enrollment(root, now=now)
        if (
            active.scope.mode not in ("explicit", "apply")
            or active.scope != owner.scope
            or active.control_sha256 != control["enrollment_sha256"]
            or active.key != owner.proposal_key
            or active.grant.qualified is not True
            or not _positive(active.grant.expires_at)
            or now >= active.grant.expires_at
        ):
            refuse("publisher_disabled")
    return owner


def load_publisher(root: Path, *, read_only: bool = False) -> PinnedPublisher:
    """Resolve trusted Review-side pins only. A reader is always disabled for new effects."""
    try:
        return _load(root, read_only=read_only, now=clock())
    except _ERRORS as exc:
        # Return only this fixed local decision. Never forward exception text.
        disabled = (
            isinstance(exc, ReviewInputError)
            and exc.diagnostic == "autofix_publisher_control_disabled"
        )
    refuse(
        "publisher_control_disabled" if disabled else "publisher_control_unavailable"
    )


def _authorized(
    owner: _Registration, authorization: Document, proposal: Document, now: int
) -> Document:
    auth = authorization["body"]
    if auth["schema"] == _AUTH:
        request = _proposal(owner, proposal, now=now, read_only=False)
        _authenticated(authorization, owner.authorization_key, _AUTH_DOMAIN)
        expected = (
            _target(proposal, owner)
            | _time_fields(auth, request, owner, now, False)
            | _explicit_source(request, auth, owner.route)
            | {"schema": _AUTH}
        )
        if canonical(auth) != canonical(expected):
            refuse("publisher_confirmation_mismatch")
    elif auth["schema"] == DELEGATED_SCHEMA:
        if owner.route != "hosted" or owner.scope.mode != "apply":
            refuse("delegation_mismatch")
        # The delegation loader reopens this publisher's enrollment. Only
        # this path needs the role-specific modules and independent policy.
        try:
            from review_sensei.autofix.delegation import validated_delegated_request

            from .autofix_delegation_control import load_delegation
        except ImportError:
            refuse("delegation_control_unavailable")
        request = validated_delegated_request(
            enrollment=owner,
            policy=load_delegation(owner.root, enrollment=owner, read_only=False),
            authorization=authorization,
            proposal=proposal,
            read_only=False,
            now=now,
        )
        proof = private.reopen(owner.root / "delegated.json", owner.proposal_key)
        if digest(proof) != auth["delegation_sha256"]:
            refuse("delegation_changed")
    else:
        refuse("publisher_confirmation_mismatch")
    if (
        request["policy_sha256"] != owner.scope.policy_digest()
        or request["expires_at"] != owner.scope.expires_at
        or request["configuration_sha256"] != owner.code_configuration_sha256
    ):
        refuse("publisher_admission_changed")
    return auth


def publication_ready(
    enrollment: PublisherEnrollment,
    *,
    authorization: Document,
    proposal: Document,
    now: int,
) -> bool:
    """Check fresh operator acknowledgement before reserving the sole publication attempt."""
    if not isinstance(enrollment, _Registration) or enrollment.read_only:
        return False
    try:
        if _load(enrollment.root, read_only=False, now=now) != enrollment:
            return False
        auth = _authorized(enrollment, authorization, proposal, now)
        identity = digest(authorization)
        path = enrollment.root / "publisher" / "ready" / (identity + ".json")
        record = parse_document(private.read(path))
        key = hmac.digest(
            enrollment.receipt_key, _KEY_DOMAIN + bytes.fromhex(identity), "sha256"
        )
        body = _authenticated(record, key, _READY_DOMAIN)
        grant, postimages = body["grant_sha256"], body["postimages_sha256"]
        checked, end = body["checked_at"], body["expires_at"]
        return (
            _hex(grant)
            and _hex(postimages)
            and len({grant, postimages, "0" * 64}) == 3
            and _positive(checked)
            and _positive(end)
            and auth["confirmed_at"] <= checked <= now < end <= auth["expires_at"]
            and now - checked <= enrollment.max_age
            and canonical(body)
            == canonical(
                {
                    "schema": "sensei.autofix-publisher-ready/1",
                    "authorization_sha256": identity,
                    "proposal_digest": auth["proposal_digest"],
                    "operation_key": auth["operation_key"],
                    "control_sha256": enrollment.control_sha256,
                    "grant_sha256": grant,
                    "postimages_sha256": postimages,
                    "checked_at": checked,
                    "expires_at": end,
                }
            )
        )
    except _ERRORS:
        return False
