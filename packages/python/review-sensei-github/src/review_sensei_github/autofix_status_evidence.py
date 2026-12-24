"""Verify the retained explicit application without accepting any write grant."""

from __future__ import annotations

import hmac
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from review_sensei.autofix.contract import (
    MAX_DOCUMENT,
    Document,
    canonical,
    digest,
    parse_document,
    validate_verification,
)
from review_sensei.errors import ReviewInputError

from .v6_recovery_ledger import canonical_sha256_bytes as sha

# Keep the supported scope aligned with scripts/ci/named_approval_preflight.py.
REPOSITORIES = {
    "malsabbagh/review-sensei": 1336322077,
    "malsabbagh/code-sensei": 1430446779,
    "malsabbagh/qa-sensei": 1451025368,
    "malsabbagh/manager-sensei": 1451025198,
    "malsabbagh/review-sensei-stable-canary": 1492927857,
}
OWNER = (13791232, "malsabbagh", "User")
REVIEWER = (317764649, "reviewsensei[bot]", "Bot")
APP_ID = 4619866
_DOMAIN = b"codesensei:autofix-publication:v1\0"
_TARGET = {
    "repository",
    "repository_id",
    "pull_request",
    "head_ref",
    "expected_head_sha",
}
_ARTIFACTS = {"proposal_digest", "request_sha256", "verification_digest"}
_AUTH = (
    _TARGET
    | _ARTIFACTS
    | {
        "operation_key",
        "policy_sha256",
        "actor_id",
        "source_kind",
        "source_id",
        "source_sha256",
        "route",
        "tree_sha",
    }
)
_RECEIPT = _AUTH | {
    "schema",
    "authorization_sha256",
    "qualification",
    "publisher_id",
    "author_id",
    "committer_id",
    "commit_sha",
    "signature",
    "dco",
    "coauthor_id",
    "code_role",
    "recorded_at",
}
_STATUS = (
    _TARGET
    | _ARTIFACTS
    | {
        "schema",
        "receipt_digest",
        "authorization_sha256",
        "pull_request_id",
        "reader_id",
        "base_ref",
        "base_sha",
        "commit_sha",
        "review_workflow_id",
        "require_signature",
        "require_dco",
        "signoff_sha256",
        "coauthor_sha256",
        "code_owner_ids",
        "require_last_push_approval",
        "required_checks",
        "fixture_sha256",
    }
)


class Hold(ReviewInputError):
    """Only closed reason codes may cross the output boundary."""

    def __init__(self, reason: str) -> None:
        if type(reason) is not str or not re.fullmatch(r"[a-z][a-z_]{1,63}", reason):
            reason = "evidence_unverified"
        super().__init__(reason)


def require(condition: object, code: str = "evidence_unverified") -> None:
    if not condition:
        raise Hold(code)


def positive(value: object) -> bool:
    return type(value) is int and 0 < value < 2**53


def identity(value: object, size: int = 64) -> bool:
    return type(value) is str and re.fullmatch(f"[a-f0-9]{{{size}}}", value) is not None


def read_file(path: Path, *, private: bool = False) -> bytes:
    if private:
        require(os.name == "posix", "receipt_key_platform_unsupported")
    require(path.is_file(), "evidence_unavailable")
    original = path.lstat()
    require(stat.S_ISREG(original.st_mode), "evidence_unavailable")
    maximum = 64 if private else MAX_DOCUMENT
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(info.st_mode) and os.path.samestat(original, info),
            "evidence_unavailable",
        )
        require(
            info.st_size <= maximum,
            "receipt_key_unavailable" if private else "evidence_unverified",
        )
        if private:
            require(
                info.st_uid == os.getuid()
                and info.st_nlink == 1
                and not info.st_mode & 0o077,
                "receipt_key_not_private",
            )
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        require(
            len(raw) == info.st_size
            and info.st_ctime_ns == after.st_ctime_ns
            and info.st_mtime_ns == after.st_mtime_ns
            and os.path.samestat(after, path.lstat()),
            "evidence_unavailable",
        )
    return raw


@dataclass(frozen=True, repr=False)
class StatusEvidence:
    policy: Document
    request: Document
    confirmation: Document
    publication: Document


def _check_policy(policy: Document) -> None:
    require(
        set(policy) == _STATUS and policy["schema"] == "reviewsensei.autofix-status/1"
    )
    require(
        policy["base_ref"] == "main"
        and policy["head_ref"] != policy["base_ref"]
        and (
            REPOSITORIES.get(policy["repository"]) == policy["repository_id"]
            or (
                # The installed CLI fixture never addresses GitHub. The
                # authenticated receipt must also say synthetic below.
                bool(policy["fixture_sha256"])
                and policy["repository"] == "example/rules"
                and policy["repository_id"] == 101
            )
        ),
        "unsupported_repository_or_branch",
    )
    for name in (
        "reader_id",
        "repository_id",
        "pull_request",
        "pull_request_id",
        "review_workflow_id",
    ):
        require(positive(policy[name]))
    for name in ("base_sha", "commit_sha", "expected_head_sha"):
        require(identity(policy[name], 40))
    for name in ("require_signature", "require_dco", "require_last_push_approval"):
        require(type(policy[name]) is bool)
    for name in ("signoff_sha256", "coauthor_sha256", "fixture_sha256"):
        require(policy[name] is None or identity(policy[name]))
    owners = policy["code_owner_ids"]
    require(
        type(owners) is list
        and all(map(positive, owners))
        and len(set(owners)) == len(owners)
    )
    checks = policy["required_checks"]
    require(type(checks) is list and 0 < len(checks) <= 100)
    names: set[str] = set()
    for check in checks:
        require(
            type(check) is dict
            and set(check) == {"kind", "name", "app_id", "workflow_id", "target"}
        )
        name = check["name"]
        require(
            check["kind"] in ("ci", "qa")
            and check["target"] in ("head", "test_merge", "merge_queue")
            and positive(check["app_id"])
            and positive(check["workflow_id"])
            and type(name) is str
            and 0 < len(name) <= 255
            and name.isprintable()
            and name.strip() == name
            and name.casefold() not in names | {"reviewsensei"}
        )
        names.add(name.casefold())
    require(any(check["kind"] == "ci" for check in checks), "required_ci_unverified")


def load_status_evidence(
    directory: Path, *, expected_sha256: str, expected_head: str, receipt_key_file: Path
) -> StatusEvidence:
    """The enrollment digest and private receipt key must come from the trusted host."""
    require(directory.is_dir() and not directory.is_symlink(), "evidence_unavailable")
    raw = read_file(directory / "status.json")
    require(sha(raw) == expected_sha256, "status_enrollment_changed")
    policy = parse_document(raw)
    _check_policy(policy)
    require(policy["commit_sha"] == expected_head, "unexpected_published_head")
    require(
        not receipt_key_file.resolve().is_relative_to(directory.resolve()),
        "receipt_key_not_independent",
    )
    key = read_file(receipt_key_file, private=True)
    require(32 <= len(key) <= 64, "receipt_key_unavailable")

    def document(name: str) -> Document:
        return parse_document(read_file(directory / (name + ".json")))

    proof = document("publication")
    require(set(proof) == {"body", "receipt_digest", "mac_sha256"})
    body = proof["body"]
    require(type(body) is dict and set(body) == _RECEIPT)
    require(
        body["schema"] == "sensei.autofix-publication/1"
        and identity(proof["mac_sha256"])
        and proof["receipt_digest"] == digest(body) == policy["receipt_digest"]
        and hmac.compare_digest(
            hmac.digest(key, _DOMAIN + canonical(body), "sha256").hex(),
            proof["mac_sha256"],
        ),
        "publication_unverified",
    )
    require(
        all(
            canonical(policy[k]) == canonical(body[k])
            for k in _TARGET | _ARTIFACTS | {"authorization_sha256", "commit_sha"}
        )
    )
    require(
        all(
            identity(body[k])
            for k in _ARTIFACTS
            | {"authorization_sha256", "source_sha256", "policy_sha256"}
        )
    )
    require(
        all(
            positive(body[k])
            for k in (
                "actor_id",
                "author_id",
                "publisher_id",
                "committer_id",
                "recorded_at",
            )
        )
    )
    require(
        body["publisher_id"] == body["author_id"]
        and policy["reader_id"]
        not in (body["publisher_id"], body["committer_id"], REVIEWER[0])
        and body["code_role"] == "implementation"
        and body["route"] in ("local", "hosted")
        and body["qualification"]
        == ("synthetic" if policy["fixture_sha256"] else "live")
        and (
            (body["source_kind"] == "cli" and body["source_id"] is None)
            or (
                body["source_kind"] in ("issue_comment", "delegated_issue_comment")
                and positive(body["source_id"])
            )
        )
        and body["signature"] in ("verified", "unsigned")
        and (not policy["require_signature"] or body["signature"] == "verified")
        and body["dco"] == ("authorized" if policy["signoff_sha256"] else "absent")
        and (not policy["require_dco"] or body["dco"] == "authorized")
        and (
            positive(body["coauthor_id"])
            if policy["coauthor_sha256"]
            else body["coauthor_id"] is None
        ),
        "publication_policy_mismatch",
    )

    authorization = document("authorization")
    require(
        set(authorization) == {"body", "mac_sha256"}
        and identity(authorization["mac_sha256"])
    )
    auth = authorization["body"]
    delegated = body["source_kind"] == "delegated_issue_comment"
    additional = {"delegation_sha256", "qualification_sha256"} if delegated else set()
    require(
        type(auth) is dict
        and set(auth)
        == _AUTH
        | {"schema", "push", "changed_paths", "confirmed_at", "expires_at"}
        | additional
        and all(identity(auth[field]) for field in additional)
    )
    request, verification = document("request"), document("verification")
    require(positive(auth["confirmed_at"]) and positive(auth["expires_at"]))
    validate_verification(verification, request, now=auth["confirmed_at"])
    require(
        digest(authorization) == body["authorization_sha256"]
        and auth["schema"]
        == (
            "sensei.autofix-publish-delegated/1"
            if delegated
            else "sensei.autofix-publish/1"
        )
        and auth["push"] is True
        and all(canonical(auth[k]) == canonical(body[k]) for k in _AUTH)
        and auth["confirmed_at"] < auth["expires_at"] <= request["expires_at"]
        and auth["confirmed_at"] <= body["recorded_at"]
        and auth["changed_paths"]
        == [f["path"] for f in request["files"] if f["access"] == "write"]
        and body["operation_key"]
        == digest(
            {
                "schema": "sensei.autofix-publish/1",
                "proposal_digest": auth["proposal_digest"],
            }
        )
        and digest(request) == body["request_sha256"]
        and request["head_repository_id"] == request["repository_id"]
        and request["base_sha"] == policy["base_sha"]
        and request["head_sha"] == body["expected_head_sha"] != body["commit_sha"]
        and not request["head_ref"].lower().startswith("refs/")
        and all(
            request[key] == body[key]
            for key in (
                "repository",
                "repository_id",
                "pull_request",
                "head_ref",
                "policy_sha256",
            )
        )
        and verification["status"] == "verified"
        and verification["evidence"] == "matched"
        and verification["digest"] == body["verification_digest"]
        and verification["tree_sha"] == body["tree_sha"],
        "original_evidence_mismatch",
    )
    return StatusEvidence(policy, request, auth, body)
