"""Authenticated handoff from the trusted Review owner to one Code publisher.

The caller reopens the original preview and obtains a fresh human admission.
Only the resulting authorization and sealed proposal cross the process boundary.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
import selectors
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TypeGuard

from ..errors import ReviewInputError
from ..execution_ledger import record_publication
from ..outbound_privacy import refuse_opaque_outbound
from ..schemas import validate_public_document
from .admission import Admission, CodeIdentity, refuse
from .contract import (
    MAX_DOCUMENT,
    Document,
    canonical,
    digest,
    parse_document,
    validate_result,
    validate_verification,
)

_AUTH = "sensei.autofix-publish/1"
_AUTH_DOMAIN = b"reviewsensei:autofix-publish:v1\0"
_PROPOSAL_DOMAIN = b"reviewsensei:autofix-proposal:v1\0"
_RECEIPT_DOMAIN = b"codesensei:autofix-publication:v1\0"
_SOURCE = ("actor_id", "source_kind", "source_id", "source_sha256")
_TARGET = ("repository", "repository_id", "pull_request", "head_ref", "policy_sha256")
_RECEIPT_FIELDS = (
    *_TARGET,
    *_SOURCE,
    "operation_key",
    "proposal_digest",
    "request_sha256",
    "verification_digest",
    "expected_head_sha",
    "tree_sha",
    "route",
)


def _positive(value: object) -> TypeGuard[int]:
    return type(value) is int and 0 < value < 2**53


def _hex(value: object, length: int = 64) -> TypeGuard[str]:
    return (
        type(value) is str and re.fullmatch(f"[0-9a-f]{{{length}}}", value) is not None
    )


@dataclass(frozen=True, repr=False)
class PublisherEnrollment:
    """Pinned by the owner outside PR content. No GitHub credential belongs here."""

    executable: Path
    executable_sha256: str
    state_dir: Path
    route: str
    qualification: str
    review_build_sha256: str
    code_build_sha256: str
    publisher_id: int
    committer_id: int
    proposal_key: bytes
    authorization_key: bytes
    receipt_key: bytes
    expires_at: int
    signature_required: bool
    dco_required: bool
    coauthor_id: int | None = None
    enabled: bool = False

    def validate(self, *, now: int, read_only: bool) -> None:
        keys = (self.proposal_key, self.authorization_key, self.receipt_key)
        if (
            not _positive(now)
            or type(read_only) is not bool
            or not all(type(k) is bytes and 32 <= len(k) <= 64 for k in keys)
            or len(set(keys)) != len(keys)
            or not all(
                _hex(x)
                for x in (
                    self.executable_sha256,
                    self.review_build_sha256,
                    self.code_build_sha256,
                )
            )
            or not all(
                _positive(x)
                for x in (self.expires_at, self.publisher_id, self.committer_id)
            )
            or self.coauthor_id is not None
            and (
                not _positive(self.coauthor_id)
                or self.coauthor_id == self.publisher_id
                # Preserve historical receipt reads across an enrollment upgrade.
                or (not read_only and self.coauthor_id == self.committer_id)
            )
            or not all(
                type(flag) is bool
                for flag in (self.enabled, self.signature_required, self.dco_required)
            )
            or self.route not in ("local", "hosted")
            or self.qualification not in ("synthetic", "live")
            or not read_only
            and (not self.enabled or now >= self.expires_at)
        ):
            refuse("publisher_disabled")


def _seal(body: Document, key: bytes, domain: bytes) -> Document:
    return {
        "body": body,
        "mac_sha256": hmac.digest(key, domain + canonical(body), "sha256").hex(),
    }


def _authenticated(
    document: Document, key: bytes, domain: bytes, label: str | None = None
) -> Document:
    fields = {"body", "mac_sha256"} | ({label} if label else set())
    if (
        type(document) is not dict
        or set(document) != fields
        or type(document["body"]) is not dict
        or not _hex(document["mac_sha256"])
        or not hmac.compare_digest(
            _seal(document["body"], key, domain)["mac_sha256"], document["mac_sha256"]
        )
        or label
        and document[label] != digest(document["body"])
    ):
        refuse("publisher_authentication_failed")
    return document["body"]


def _proposal(
    enrollment: PublisherEnrollment, proposal: Document, *, now: int, read_only: bool
) -> Document:
    enrollment.validate(now=now, read_only=read_only)
    body = _authenticated(
        proposal, enrollment.proposal_key, _PROPOSAL_DOMAIN, "proposal_digest"
    )
    validate_public_document(proposal, "autofix-proposal")
    request, result, proof = body["request"], body["result"], body["verification"]
    # Historical reads still require the original MAC, schema, builds and proof.
    at = 0 if read_only else now
    validate_result(result, request, now=at)
    validate_verification(proof, request, now=at)
    if (
        request["head_repository_id"] != request["repository_id"]
        or body["review_build_sha256"] != enrollment.review_build_sha256
        or body["code_build_sha256"] != enrollment.code_build_sha256
        or result["state"] != "proposal_ready"
        or proof["status"] != "verified"
        or proof["evidence"] != "matched"
        or any(proof[k] != result[k] for k in ("run_id", "patch_sha256"))
    ):
        refuse("publisher_proposal_ineligible")
    return request


def _current(admission: Admission, request: Document, now: int) -> Document:
    route = CodeIdentity(
        request["provider"], request["model"], request["configuration_sha256"]
    )
    return admission.request(route, now=now)


def _target(proposal: Document, enrollment: PublisherEnrollment) -> Document:
    request = proposal["body"]["request"]
    proof = proposal["body"]["verification"]
    selected = proposal["proposal_digest"]
    return {
        **{k: request[k] for k in _TARGET},
        "operation_key": digest({"schema": _AUTH, "proposal_digest": selected}),
        "proposal_digest": selected,
        "request_sha256": digest(request),
        "verification_digest": proof["digest"],
        "expected_head_sha": request["head_sha"],
        "tree_sha": proof["tree_sha"],
        "changed_paths": [
            row["path"] for row in request["files"] if row["access"] == "write"
        ],
        "route": enrollment.route,
        "push": True,
    }


def _explicit_source(request: Document, source: Document, route: str) -> Document:
    actor, kind, event, fingerprint = (source.get(k) for k in _SOURCE)
    if (
        not all(k in source for k in _SOURCE)
        or not _positive(actor)
        or not _hex(fingerprint)
        or fingerprint == request["source_sha256"]
        or not (
            kind == "cli"
            and event is None
            or kind == "issue_comment"
            and route == "hosted"
            and _positive(event)
            and event != request["source_id"]
        )
    ):
        refuse("publisher_fresh_confirmation_required")
    return {k: source[k] for k in _SOURCE}


def authorize_apply(
    *,
    enrollment: PublisherEnrollment,
    proposal: Document,
    admission: Admission,
    expected_digest: str,
    expected_head: str,
    previewed_at: int,
    confirmed_at: int,
    now: int,
    push: bool,
) -> Document:
    """Sign only after the owner rereads an authorized, unedited confirmation."""
    if push is not True:
        refuse("explicit_push_required")
    request = _proposal(enrollment, proposal, now=now, read_only=False)
    if (
        admission.scope.mode not in ("explicit", "apply")
        or expected_digest != proposal["proposal_digest"]
        or expected_head != request["head_sha"]
        or not _positive(previewed_at)
        or not _positive(confirmed_at)
        or not previewed_at <= confirmed_at <= now
    ):
        refuse("publisher_confirmation_mismatch")
    current = _current(admission, request, now)
    source = _explicit_source(request, current, enrollment.route)
    if canonical(current) != canonical(
        request | source | {"operation_key": current["operation_key"]}
    ):
        refuse("publisher_admission_changed")
    body = (
        _target(proposal, enrollment)
        | source
        | {
            "schema": _AUTH,
            "confirmed_at": confirmed_at,
            "expires_at": min(request["expires_at"], enrollment.expires_at),
        }
    )
    return _seal(body, enrollment.authorization_key, _AUTH_DOMAIN)


def _time_fields(
    auth: Document,
    request: Document,
    enrollment: PublisherEnrollment,
    now: int,
    read_only: bool,
) -> Document:
    start, end = auth.get("confirmed_at"), auth.get("expires_at")
    if (
        not _positive(start)
        or not _positive(end)
        or not start <= now
        or not start < end <= request["expires_at"]
        or not read_only
        and not now < end <= enrollment.expires_at
    ):
        refuse("publisher_confirmation_expired")
    return {"confirmed_at": start, "expires_at": end}


def invoke_publisher(
    *,
    enrollment: PublisherEnrollment,
    authorization: Document,
    proposal: Document,
    read_only: bool,
    now: int,
) -> Document:
    """Send at most once per call. Recover ambiguous calls only with read_only=True."""
    request = _proposal(enrollment, proposal, now=now, read_only=read_only)
    auth = _authenticated(authorization, enrollment.authorization_key, _AUTH_DOMAIN)
    expected = (
        _target(proposal, enrollment)
        | {"schema": _AUTH}
        | _explicit_source(request, auth, enrollment.route)
        | _time_fields(auth, request, enrollment, now, read_only)
    )
    if canonical(expected) != canonical(auth):
        refuse("publisher_confirmation_mismatch")
    return _invoke_authenticated(enrollment, authorization, proposal, read_only, now)


def _check_installation(enrollment: PublisherEnrollment) -> None:
    tool, state = enrollment.executable, enrollment.state_dir
    if (
        os.name != "posix"
        or not all(
            isinstance(path, Path)
            and path.is_absolute()
            and path.resolve(strict=True) == path
            for path in (tool, state)
        )
        or not state.is_dir()
        or state.stat().st_uid != os.getuid()
        or state.stat().st_mode & 0o077
        or tool.is_relative_to(state)
        or not tool.is_file()
        or not os.access(tool, os.X_OK)
        or tool.stat().st_uid not in {0, os.getuid()}
        or tool.stat().st_mode & 0o022
        or tool.stat().st_size > 128 * 1024 * 1024
    ):
        refuse("publisher_installation_untrusted")
    with tool.open("rb") as stream:
        if (
            hashlib.file_digest(stream, "sha256").hexdigest()
            != enrollment.executable_sha256
        ):
            refuse("publisher_installation_untrusted")


def _run(argv: list[str], directory: Path) -> bytes:
    # No caller environment, inherited descriptors, Git settings, checkout,
    # stderr, prompt or retry. Limit the response while the process is running.
    environment = {
        "HOME": str(directory),
        "PATH": os.defpath,
        "LC_ALL": "C",
        "PYTHONNOUSERSITE": "1",
        "PYTHONSAFEPATH": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    deadline = time.monotonic() + 120
    with (
        subprocess.Popen(
            argv,
            env=environment,
            cwd=directory,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        ) as child,
        selectors.DefaultSelector() as selector,
    ):
        try:
            assert child.stdout is not None
            selector.register(child.stdout, selectors.EVENT_READ)
            raw = bytearray()
            while len(raw) <= MAX_DOCUMENT:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(timeout=remaining):
                    break
                part = os.read(
                    child.stdout.fileno(), min(65536, MAX_DOCUMENT + 1 - len(raw))
                )
                if not part:
                    if child.wait(timeout=max(0.0, deadline - time.monotonic())) == 0:
                        return bytes(raw)
                    break
                raw.extend(part)
            refuse("publisher_unresolved")
        finally:
            if child.poll() is None:
                child.kill()


def _invoke_authenticated(
    enrollment: PublisherEnrollment,
    authorization: Document,
    proposal: Document,
    read_only: bool,
    now: int,
) -> Document:
    refuse_opaque_outbound()
    started = time.monotonic()
    try:
        _check_installation(enrollment)
        with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
            directory = Path(temporary).resolve()
            argv = [
                str(enrollment.executable),
                "--state-dir",
                str(enrollment.state_dir),
                "autofix-publish",
                "read" if read_only else "apply",
            ]
            for name, document in (
                ("authorization", authorization),
                ("proposal", proposal),
            ):
                path = directory / (name + ".json")
                with os.fdopen(
                    os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "wb"
                ) as stream:
                    stream.write(canonical(document))
                argv.extend(("--" + name, str(path)))
            argv.append("--json")
            if not read_only:
                argv.append("--push")
                record_publication(boundary="autofix.publish", detail="apply")
            raw = _run(argv, directory)
        return _result(
            parse_document(raw),
            enrollment,
            authorization,
            now + math.ceil(time.monotonic() - started),
        )
    except (
        OSError,
        ValueError,
        RuntimeError,
        subprocess.SubprocessError,
        ReviewInputError,
    ):
        # Even a local error or a malformed acknowledgement can follow a send.
        # No exception payload, output bytes or executable path crosses this boundary.
        pass
    refuse("publisher_unresolved")


def _receipt(
    receipt: Document,
    enrollment: PublisherEnrollment,
    authorization: Document,
    now: int,
) -> str:
    body = _authenticated(
        receipt, enrollment.receipt_key, _RECEIPT_DOMAIN, "receipt_digest"
    )
    auth = authorization["body"]
    signature, dco, commit, recorded = (
        body.get(k) for k in ("signature", "dco", "commit_sha", "recorded_at")
    )
    expected = {
        **{k: auth[k] for k in _RECEIPT_FIELDS},
        "schema": "sensei.autofix-publication/1",
        "authorization_sha256": digest(authorization),
        "publisher_id": enrollment.publisher_id,
        "author_id": enrollment.publisher_id,
        "committer_id": enrollment.committer_id,
        "qualification": enrollment.qualification,
        "coauthor_id": enrollment.coauthor_id,
        "code_role": "implementation",
        "signature": signature,
        "dco": dco,
        "commit_sha": commit,
        "recorded_at": recorded,
    }
    if (
        canonical(expected) != canonical(body)
        or not _hex(commit, 40)
        or commit in ("0" * 40, auth["expected_head_sha"])
        or not _positive(recorded)
        or not auth["confirmed_at"] <= recorded <= now
        or signature not in ("verified", "unsigned")
        or enrollment.signature_required
        and signature != "verified"
        or dco not in ("authorized", "absent")
        or enrollment.dco_required
        and dco != "authorized"
    ):
        refuse("publisher_receipt_mismatch")
    return commit


# Never pass arbitrary diagnostic text from a subprocess into public output.
_HELD = {
    "autofix_intent_unresolved",
    "autofix_publisher_unavailable",
    "autofix_write_unresolved",
    "autofix_actor_unverified",
    "autofix_publication_unobserved",
    "autofix_control_unavailable",
}
_REFUSED = {
    "autofix_grant_revoked",
    "autofix_stale_target",
    "autofix_permission_revoked",
    "autofix_protected_target",
    "autofix_publisher_disabled",
    "autofix_hosted_unqualified",
    "autofix_confirmation_expired",
    "autofix_dco_unavailable",
    "autofix_linkage_unqualified",
    "autofix_credential_unqualified",
    "autofix_signing_unqualified",
    "autofix_postimage_mismatch",
    "autofix_attribution_unverified",
    "autofix_publisher_unverified",
    "autofix_receiver_untrusted",
    "autofix_fence_unavailable",
    "autofix_target_changed",
    "autofix_evidence_changed",
    "autofix_authentication_failed",
    "autofix_publication_invalid",
    "autofix_symbolic_target",
    "autofix_hosted_mode_unqualified",
    "autofix_github_unavailable",
    "autofix_git_operation_failed",
}


def valid_nonconfirmation(status: object, reason: object) -> bool:
    """The only non-confirmed observations safe to retain and render."""
    return type(reason) is str and (
        status == "held"
        and reason in _HELD
        or status == "refused"
        and reason in _REFUSED
        or status == "discrepant"
        and reason == "autofix_commit_mismatch"
    )


def _result(
    envelope: Document,
    enrollment: PublisherEnrollment,
    authorization: Document,
    now: int,
) -> Document:
    data = validate_publication_result(
        envelope.get("data"), enrollment, authorization, now
    )
    expected = {
        "kind": "command_result",
        "schema_version": "1.0",
        "command": "autofix-publish",
        "operation_key": authorization["body"]["operation_key"],
        "ok": True,
        "disposition": "observed",
        "run_id": None,
        "run_revision": None,
        "state": None,
        "errors": [],
        "warnings": [],
        "next_actions": [],
        "extensions": {},
        "data": data,
    }
    if canonical(envelope) != canonical(expected):
        refuse("publisher_unresolved")
    return data


def validate_publication_result(
    data: object, enrollment: PublisherEnrollment, authorization: Document, now: int
) -> Document:
    """Check the same result and signed receipt on first observation and replay."""
    auth = authorization["body"]
    if type(data) is not dict:
        refuse("publisher_unresolved")
    status, reason, head, receipt = (
        data.get(k) for k in ("status", "reason", "observed_head_sha", "receipt")
    )
    if head is not None and (not _hex(head, 40) or head == "0" * 40):
        refuse("publisher_unresolved")
    if status == "confirmed":
        if type(receipt) is not dict:
            refuse("publisher_unresolved")
        commit = _receipt(receipt, enrollment, authorization, now)
        if reason is not None and (
            reason != "autofix_head_unavailable" or head is not None
        ):
            refuse("publisher_unresolved")
        current = commit == head
    else:
        if (
            receipt is not None
            or not valid_nonconfirmation(status, reason)
            or (status == "refused" and head is not None)
        ):
            refuse("publisher_unresolved")
        current = False
    expected = {
        "schema": "sensei.autofix-publish-result/1",
        "status": status,
        "reason": reason,
        "operation_key": auth["operation_key"],
        "proposal_digest": auth["proposal_digest"],
        "expected_head_sha": auth["expected_head_sha"],
        "observed_head_sha": head,
        "current": current,
        "receipt": receipt,
    }
    if canonical(data) != canonical(expected):
        refuse("publisher_unresolved")
    return data
