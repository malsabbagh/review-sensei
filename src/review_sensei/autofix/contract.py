"""The data-only boundary shared with the standalone CodeSensei CLI.

An operation key names the first submission. A record digest selects the
exact preview a maintainer inspected. Neither is an authorization token.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, NoReturn

from ..errors import ReviewInputError
from ..patches import MAX_PATCH_BYTES, MAX_PATCH_FILES, create_patch_suggestion
from ..schemas import validate_public_document
from ..validation import validate_bounded_text, validate_repository_path

Document = dict[str, Any]
REQUEST = "sensei.autofix-request/1"
RESULT = "sensei.autofix-result/1"
PROPOSAL = "sensei.autofix-proposal/1"
MAX_DOCUMENT = 1_048_576  # Code's native JSON reader.
_MAX_INT = 2**53 - 1
_MAC_DOMAIN = b"reviewsensei:autofix-proposal:v1\x00"


def _invalid() -> NoReturn:
    raise ReviewInputError("autofix_invalid_document")


def _object(pairs: list[tuple[str, object]]) -> Document:
    if len(pairs) != len(dict(pairs)):
        _invalid()
    return dict(pairs)


def _no_number(_: str) -> NoReturn:
    _invalid()


def _strict(value: object, depth: int = 0) -> None:
    if depth > 64:
        _invalid()
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                _invalid()
            _strict(item, depth + 1)
    elif type(value) is list:
        for item in value:
            _strict(item, depth + 1)
    elif type(value) is int:
        if abs(value) > _MAX_INT:
            _invalid()
    elif value is not None and type(value) not in {bool, str}:
        _invalid()


def canonical(value: object) -> bytes:
    _strict(value)
    try:
        raw = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    except (ValueError, RecursionError):
        _invalid()
    if len(raw) > MAX_DOCUMENT:
        _invalid()
    return raw


def parse_document(raw: bytes) -> Document:
    if type(raw) is not bytes or len(raw) > MAX_DOCUMENT:
        _invalid()
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_object,
            parse_constant=_no_number,
            parse_float=_no_number,
        )
    except (ValueError, RecursionError):
        _invalid()
    if type(data) is not dict:
        _invalid()
    canonical(data)
    return data


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def operation_key(request: Document) -> str:
    # Changing only the expiry cannot give an existing operation a fresh key.
    return digest(
        {k: v for k, v in request.items() if k not in {"operation_key", "expires_at"}}
    )


def _validate_ref(name: str) -> None:
    if (
        name.startswith(("-", "/"))
        or name.endswith(".")
        or ".." in name
        or any(
            not part or part.startswith(".") or part.endswith(".lock")
            for part in name.split("/")
        )
        or not re.fullmatch("[a-zA-Z0-9._/-]+", name)
    ):
        raise ReviewInputError("autofix_invalid_head_ref")


def _validate_files(files: list[Document]) -> None:
    paths: list[str] = []
    writes = 0
    for item in files:
        path = validate_repository_path(item["path"])
        if not re.fullmatch("[A-Za-z0-9_./-]+", path) or any(
            part.startswith(".")
            or len(part) > 255
            or part.casefold() in {"agents.md", "gemini.md", "claude.md", "codeowners"}
            for part in path.split("/")
        ):
            raise ReviewInputError("autofix_protected_path")
        paths.append(path)
        writes += item["access"] == "write"
    folded = {p.casefold() for p in paths}
    if (
        not 1 <= writes <= MAX_PATCH_FILES
        or len(paths) - writes > 32
        or paths != sorted(paths)
        or len(folded) != len(paths)
        or any(p.startswith(q + "/") for p in folded for q in folded)
    ):
        raise ReviewInputError("autofix_invalid_scope")


def validate_request(request: Document, *, now: int) -> None:
    canonical(request)
    validate_public_document(request, "autofix-request")
    for name in (
        "head_sha",
        "merge_base_sha",
        "base_sha",
        "tree_sha",
        "finding_id",
        "repository",
        "provider",
    ):
        if request[name].endswith("\n"):
            _invalid()
    if request["repository"].split("/")[-1] in {".", ".."}:
        _invalid()
    _validate_ref(request["head_ref"])
    _validate_files(request["files"])
    for name, size in (("behavior", 4096), ("model", 256)):
        value = validate_bounded_text(
            request[name], size, label=name, allow_empty=False
        )
        if not value.strip() or any(
            not ch.isprintable() and ch not in "\n\t" for ch in value
        ):
            _invalid()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,255}", request["model"]):
        _invalid()
    if request["operation_key"] != operation_key(request):
        raise ReviewInputError("autofix_request_mismatch")
    if type(now) is not int or now < 0 or request["expires_at"] <= now:
        raise ReviewInputError("autofix_expired")


def validate_result(result: Document, request: Document, *, now: int) -> None:
    validate_request(request, now=now)
    canonical(result)
    validate_public_document(result, "autofix-result")
    if (
        result["operation_key"] != request["operation_key"]
        or result["request_sha256"] != digest(request)
        or result["configuration_sha256"] != request["configuration_sha256"]
    ):
        raise ReviewInputError("autofix_result_mismatch")
    provenance = result["provenance"]
    if (
        provenance["provider"] != request["provider"]
        or provenance["model"] != request["model"]
        or any(
            not field.isprintable() or field.strip() != field
            for field in provenance.values()
            if type(field) is str
        )
        or (result["reason"] and result["reason"].endswith("\n"))
    ):
        raise ReviewInputError("autofix_route_mismatch")


def validate_verification(receipt: Document, request: Document, *, now: int) -> None:
    """Check content binding. The caller must obtain this from the pinned verifier."""
    validate_request(request, now=now)
    canonical(receipt)
    validate_public_document(receipt, "autofix-verification")
    if (
        receipt["digest"] != digest({k: v for k, v in receipt.items() if k != "digest"})
        or receipt["request_sha256"] != digest(request)
        or any(
            receipt[k] != request[k]
            for k in ("operation_key", "head_sha", "oracle_sha256")
        )
        or (receipt["evidence"] == "incomplete")
        != (receipt["status"] == "inconclusive")
    ):
        raise ReviewInputError("autofix_verification_mismatch")
    baseline = receipt["baseline"]
    reproduced = (baseline["verdict"], baseline["reason"]) == (
        "failure",
        "expected_failure",
    )
    if receipt["run_id"] is None:
        if (
            receipt["tree_sha"] != request["tree_sha"]
            or (receipt["status"] == "reproduced") != reproduced
            or (receipt["status"] == "disputed" and baseline["verdict"] != "pass")
        ):
            raise ReviewInputError("autofix_baseline_mismatch")
        return
    writes = [f for f in request["files"] if f["access"] == "write"]
    files = receipt["candidate_files"]
    if not reproduced or [(f["path"], f["mode"]) for f in files] != [
        (f["path"], f["mode"]) for f in writes
    ]:
        raise ReviewInputError("autofix_candidate_mismatch")
    if receipt["status"] == "verified":
        after = receipt["candidate"]
        if (
            (after["verdict"], after["reason"]) != ("pass", "expected_behavior")
            or receipt["tree_sha"] == request["tree_sha"]
            or any(
                old["blob_sha"] == new["blob_sha"]
                for old, new in zip(writes, files, strict=True)
            )
        ):
            raise ReviewInputError("autofix_candidate_mismatch")


def _validate_patch(request: Document, result: Document, patch: bytes) -> None:
    if (
        type(patch) is not bytes
        or len(patch) > MAX_PATCH_BYTES
        or hashlib.sha256(patch).hexdigest() != result["patch_sha256"]
    ):
        raise ReviewInputError("autofix_patch_mismatch")
    try:
        text = patch.decode("utf-8")
    except UnicodeError:
        _invalid()
    modes = {
        item["path"]: item["mode"]
        for item in request["files"]
        if item["access"] == "write"
    }
    # Only reached for a trusted admission and independently verified proposal.
    # Reuse the suggestion-only path and its exact-scope rules.
    create_patch_suggestion(
        {
            "id": request["finding_id"],
            "status": "verified",
            "affected_paths": tuple(modes),
        },
        base_sha=request["base_sha"],
        head_sha=request["head_sha"],
        patch=text,
        allowed_paths=tuple(modes),
        snapshot_modes=modes,
    )


def _mac(key: bytes, body: Document) -> str:
    if type(key) is not bytes or len(key) < 32:
        raise ReviewInputError("autofix_missing_seal_key")
    return hmac.new(key, _MAC_DOMAIN + canonical(body), hashlib.sha256).hexdigest()


def seal_proposal(
    *,
    key: bytes,
    request: Document,
    result: Document,
    baseline: Document,
    verification: Document,
    patch: bytes,
    review_build_sha256: str,
    code_build_sha256: str,
    now: int,
) -> Document:
    """Host only. Bind live admission, native observations and exact suggested bytes."""
    validate_result(result, request, now=now)
    validate_verification(baseline, request, now=now)
    validate_verification(verification, request, now=now)
    if (
        result["state"] != "proposal_ready"
        or baseline["status"] != "reproduced"
        or verification["status"] != "verified"
        or any(
            verification[k] != baseline[k] for k in ("baseline", "environment_sha256")
        )
        or any(verification[k] != result[k] for k in ("run_id", "patch_sha256"))
    ):
        raise ReviewInputError("autofix_unverified_proposal")
    _validate_patch(request, result, patch)
    body = {
        "schema": PROPOSAL,
        "request": request,
        "result": result,
        "verification": verification,
        "review_build_sha256": review_build_sha256,
        "code_build_sha256": code_build_sha256,
    }
    record = {
        "body": body,
        "proposal_digest": digest(body),
        "mac_sha256": _mac(key, body),
    }
    validate_public_document(record, "autofix-proposal")
    return parse_document(canonical(record))


def open_proposal(
    raw: bytes,
    *,
    key: bytes,
    expected_digest: str,
    request: Document,
    result: Document,
    baseline: Document,
    verification: Document,
    patch: bytes,
    review_build_sha256: str,
    code_build_sha256: str,
    now: int,
) -> Document:
    """Require fresh authority and retained native evidence outside the record."""
    stored = parse_document(raw)
    validate_public_document(stored, "autofix-proposal")
    if stored["proposal_digest"] != expected_digest or not hmac.compare_digest(
        _mac(key, stored["body"]), stored["mac_sha256"]
    ):
        raise ReviewInputError("autofix_invalid_seal")
    expected = seal_proposal(
        key=key,
        request=request,
        result=result,
        baseline=baseline,
        verification=verification,
        patch=patch,
        review_build_sha256=review_build_sha256,
        code_build_sha256=code_build_sha256,
        now=now,
    )
    if canonical(expected) != canonical(stored):
        raise ReviewInputError("autofix_proposal_mismatch")
    return expected
