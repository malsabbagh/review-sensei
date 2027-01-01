"""Create the private, immutable input to the independent post-push reader."""

from __future__ import annotations

import re
import stat
import tempfile
from pathlib import Path
from urllib.parse import unquote

from review_sensei.autofix import private
from review_sensei.autofix.contract import (
    Document,
    canonical,
    digest,
    parse_document,
    validate_result,
)
from review_sensei.schemas import validate_public_document

from .autofix_status_evidence import (
    Hold,
    identity,
    load_status_evidence,
    read_file,
    require,
)
from .v6_recovery_ledger import canonical_sha256_bytes as sha

_METADATA = {
    "pull_request_id",
    "reader_id",
    "base_ref",
    "review_workflow_id",
    "require_signature",
    "require_dco",
    "signoff_sha256",
    "coauthor_sha256",
    "code_owner_ids",
    "require_last_push_approval",
    "required_checks",
}
_SUBJECT = {
    "repository",
    "repository_id",
    "pull_request",
    "head_ref",
    "expected_head_sha",
    "commit_sha",
    "proposal_digest",
    "request_sha256",
    "verification_digest",
    "authorization_sha256",
}
_PRIVATE_TEXT = re.compile(
    r"(?i)(?:\b(?:github_pat|gh[pousr])_[a-z0-9_]+|\b(?:bearer|basic)\s+\S+"
    r"|\bsk-[a-z0-9_-]{8,}|\b(?:[a-z_]*token|password|secret|api[_-]?key)\s*[:=]|-----BEGIN [A-Z ]*KEY-----"
    r"|https?://[^\s/@]+@|file://|\b[A-Z]:[\\/]|~/|/(?:users|home|private|tmp|root|var|etc|volumes|run)/)"
)
_PRIVATE_FIELDS = {
    "token",
    "authorization",
    "password",
    "credential",
    "credentials",
    "secret",
    "api_key",
    "private_key",
    "receipt_key",
    "headers",
    "cookie",
    "key",
    "key_file",
    "receipt_key_file",
    "pat",
}


def _screen(value: object, paths: tuple[str, ...]) -> None:
    if type(value) is dict:
        for key, item in value.items():
            require(
                key.casefold().replace("-", "_") not in _PRIVATE_FIELDS
                and not key.casefold().endswith(
                    ("_token", "_secret", "_password", "_private_key", "_api_key")
                ),
                "private_input_refused",
            )
            _screen(key, paths)
            _screen(item, paths)
    elif type(value) is list:
        for item in value:
            _screen(item, paths)
    elif type(value) is str:
        text = unquote(value)
        require(
            not _PRIVATE_TEXT.search(text) and not any(path in text for path in paths),
            "private_input_refused",
        )


def _fixture(responses: Document, repository: str) -> bytes:
    require(
        set(responses) == {"requests"} and type(responses["requests"]) is list,
        "fixture_invalid",
    )
    for row in responses["requests"]:
        require(
            type(row) is dict
            and set(row) == {"method", "path", "body_sha256", "status", "response"}
            and type(row["status"]) is int
            and 100 <= row["status"] <= 599
            and identity(row["body_sha256"])
            and type(row["path"]) is str
            and row["path"].isprintable()
            and (
                row["method"] == "POST"
                and row["path"] == "/graphql"
                and row["body_sha256"] != sha(b"")
                or row["method"] == "GET"
                and row["body_sha256"] == sha(b"")
                and (
                    row["path"] == "/user"
                    or row["path"].startswith(f"/repos/{repository}/")
                )
            ),
            "fixture_invalid",
        )
    return canonical(responses)


def _documents(
    metadata: Document,
    proposal: Document,
    authorization: Document,
    result: Document,
    *,
    responses: Document | None,
) -> tuple[dict[str, bytes], str]:
    require(set(metadata) == _METADATA, "status_metadata_invalid")
    require(
        result.get("status") == "confirmed" and type(result.get("receipt")) is dict,
        "publication_unconfirmed",
    )
    publication = result["receipt"]
    body = publication["body"]
    commit = body["commit_sha"]
    observed = result["observed_head_sha"]
    # A subsequent push or an unavailable branch cannot change the recorded commit.
    require(
        (observed is None or identity(observed, 40) and observed != "0" * 40)
        and (
            result["reason"] is None
            or result["reason"] == "autofix_head_unavailable"
            and observed is None
        )
        and canonical(result)
        == canonical(
            {
                "schema": "sensei.autofix-publish-result/1",
                "status": "confirmed",
                "reason": result["reason"],
                "receipt": publication,
                "observed_head_sha": observed,
                "current": observed == commit,
                "operation_key": body["operation_key"],
                "proposal_digest": body["proposal_digest"],
                "expected_head_sha": body["expected_head_sha"],
            }
        ),
        "publication_result_mismatch",
    )
    # The caller has reopened the sealed preview. Independently bind its complete
    # body to the authenticated receipt without exporting the preview or its key.
    validate_public_document(proposal, "autofix-proposal")
    original = proposal["body"]
    request, verification = original["request"], original["verification"]
    validate_result(
        original["result"], request, now=authorization["body"]["confirmed_at"]
    )
    require(
        proposal["proposal_digest"] == digest(original) == body["proposal_digest"]
        and all(
            verification[k] == original["result"][k] for k in ("run_id", "patch_sha256")
        ),
        "original_evidence_mismatch",
    )
    if body["source_kind"] == "delegated_issue_comment":
        require(
            request["source_kind"] == "issue_comment"
            and all(
                canonical(request[k]) == canonical(body[k])
                for k in ("source_id", "source_sha256", "actor_id")
            ),
            "original_evidence_mismatch",
        )
    require(
        body["qualification"] == ("live" if responses is None else "synthetic"),
        "fixture_mismatch",
    )
    files = {
        "request.json": canonical(request),
        "verification.json": canonical(verification),
        "authorization.json": canonical(authorization),
        "publication.json": canonical(publication),
    }
    if responses is not None:
        files["responses.json"] = _fixture(responses, request["repository"])
    manifest = (
        metadata
        | {k: body[k] for k in _SUBJECT}
        | {
            "schema": "reviewsensei.autofix-status/1",
            "base_sha": request["base_sha"],
            "receipt_digest": publication["receipt_digest"],
            "fixture_sha256": None
            if responses is None
            else sha(files["responses.json"]),
        }
    )
    files["status.json"] = canonical(manifest)
    return files, commit


def _verify(directory: Path, files: dict[str, bytes], commit: str, key: Path) -> str:
    private.directory(directory)
    require(
        {item.name for item in directory.iterdir()} == set(files),
        "status_bundle_incomplete",
    )
    for name, expected in files.items():
        path = directory / name
        require(
            stat.S_IMODE(path.lstat().st_mode) == 0o400
            and private.read(path) == expected,
            "status_bundle_changed",
        )
    pinned = sha(files["status.json"])
    load_status_evidence(
        directory, expected_sha256=pinned, expected_head=commit, receipt_key_file=key
    )
    return pinned


def write_status_bundle(
    *,
    destination: Path,
    metadata: Document,
    proposal: Document,
    authorization: Document,
    result: Document,
    receipt_key_file: Path,
    responses: Document | None = None,
) -> str:
    """Return SHA-256 of the exact status.json bytes. Never replace a prior record.

    The operator supplies reader metadata for this PR separately from the
    already authenticated proposal and reply. Fixture captures are synthetic only.
    """
    reason = "status_bundle_unavailable"
    try:
        parent = private.directory(destination.parent)
        require(
            destination.name not in ("", ".", "..")
            and receipt_key_file.is_absolute()
            and receipt_key_file.resolve(strict=True) == receipt_key_file
            and not receipt_key_file.is_relative_to(destination),
            "receipt_key_not_independent",
        )
        files, commit = _documents(
            *(
                parse_document(canonical(value))
                for value in (metadata, proposal, authorization, result)
            ),
            responses=None
            if responses is None
            else parse_document(canonical(responses)),
        )
        key = read_file(receipt_key_file, private=True)
        require(32 <= len(key) <= 64, "receipt_key_unavailable")
        for raw in files.values():
            require(
                key not in raw and key.hex().encode() not in raw,
                "private_input_refused",
            )
            _screen(parse_document(raw), (str(destination), str(receipt_key_file)))
        if private.exists(destination):
            return _verify(destination, files, commit, receipt_key_file)
        # Validate a private staging copy with the independent reader before
        # claiming the final directory. mkdir is exclusive even for empty dirs.
        with tempfile.TemporaryDirectory(dir=parent) as temp:
            staging = Path(temp)
            for name, raw in files.items():
                private.create(staging / name, raw)
            _verify(staging, files, commit, receipt_key_file)
        try:
            destination.mkdir(mode=0o700)
        except FileExistsError:
            return _verify(destination, files, commit, receipt_key_file)
        private.sync_directory(parent)
        for name, raw in files.items():
            private.create(destination / name, raw)
        return _verify(destination, files, commit, receipt_key_file)
    except Hold as exc:
        if re.fullmatch(r"[a-z][a-z_]{1,63}", str(exc)):
            reason = str(exc)
    except (OSError, KeyError, TypeError, AttributeError, ValueError, RuntimeError):
        pass
    # Neither a private path nor the input that failed validation belongs in a diagnostic.
    raise Hold(reason)
