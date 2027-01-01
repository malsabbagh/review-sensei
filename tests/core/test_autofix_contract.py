"""The fixture key is synthetic. Real keys belong only to a trusted private host."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest

from review_sensei.autofix.contract import (
    MAX_DOCUMENT,
    canonical,
    digest,
    open_proposal,
    operation_key,
    parse_document,
    seal_proposal,
    validate_request,
    validate_result,
    validate_verification,
)
from review_sensei.errors import ReviewInputError

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures/schemas/golden"
PATCH = (
    b"diff --git a/src/stock.py b/src/stock.py\n"
    b"--- a/src/stock.py\n+++ b/src/stock.py\n"
    b"@@ -1 +1 @@\n-return stock - 2\n+return stock - 1\n"
)


def fixture(name):
    return parse_document((GOLDEN / f"autofix-{name}.json").read_bytes())


def redigest(receipt):
    receipt["digest"] = digest({k: v for k, v in receipt.items() if k != "digest"})


def arguments():
    request = fixture("request")
    verification = fixture("verification")
    baseline = deepcopy(verification)
    baseline.update(
        tree_sha=request["tree_sha"],
        status="reproduced",
        run_id=None,
        diff_sha256=None,
        patch_sha256=None,
        candidate=None,
        candidate_files=None,
    )
    redigest(baseline)
    return dict(
        key=bytes(range(32)),
        request=request,
        result=fixture("result"),
        baseline=baseline,
        verification=verification,
        patch=PATCH,
        review_build_sha256=digest("review"),
        code_build_sha256=digest("code"),
        now=1,
    )


def test_golden_roundtrip():
    args = arguments()
    proposal = seal_proposal(**args)
    assert proposal == fixture("proposal")
    assert (
        digest(args["request"])
        == "ec5cf37b64ae06173f2e35636a59909c06bbe4846b1f846e5a190bc8aa4d9a1b"
    )
    selected = proposal["proposal_digest"]
    assert (
        selected == "d73ece829bb38b7051d255c86bad4da634f132447ebd01e0215bb5d8c14a9f2e"
    )
    assert (
        open_proposal(canonical(proposal), expected_digest=selected, **args) == proposal
    )
    assert (
        len(
            {
                selected,
                args["result"]["proposal_sha256"],
                args["result"]["patch_sha256"],
                args["verification"]["diff_sha256"],
            }
        )
        == 4
    )
    args["request"]["files"].clear()
    assert proposal == fixture("proposal")


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a":1,"a":2}',
        b'{"a":{"b":0,"b":1}}',
        b'{"n":1.0}',
        b'{"n":1e9}',
        b'{"n":NaN}',
        b'{"n":Infinity}',
        b'{"n":9007199254740992}',
        b"[]",
        b"\xff",
        b'{"a":"\\ud801"}',
        b'{"a":' + b"[" * 65 + b"]" * 65 + b"}",
        b" " * MAX_DOCUMENT + b"{}",
    ],
)
def test_unambiguous_interchange(raw):
    with pytest.raises(ReviewInputError):
        parse_document(raw)


def test_canonical():
    assert (
        canonical({"z": None, "a": [True, -1, "é"]})
        == '{"a":[true,-1,"é"],"z":null}'.encode()
    )
    for bad in ({"a": (1,)}, {1: "s"}, {"a": float("nan")}, {"x": b"private"}):
        with pytest.raises(ReviewInputError):
            canonical(bad)


def test_binding_all_inputs_and_no_refresh_by_expiration():
    request = fixture("request")
    for k in request.keys() - {"operation_key", "expires_at"}:
        assert operation_key({**request, k: "changed"}) != request["operation_key"]
    later = {**request, "expires_at": request["expires_at"] + 1}
    assert operation_key(later) == request["operation_key"]
    validate_request(later, now=request["expires_at"])
    with pytest.raises(ReviewInputError, match="expired"):
        validate_request(request, now=request["expires_at"])
    with pytest.raises(ReviewInputError, match="result_mismatch"):
        validate_result(fixture("result"), later, now=1)


@pytest.mark.parametrize(
    "field,value",
    [
        ("pull_request", True),
        ("head_sha", "f" * 39 + "\n"),
        ("branch", "spoofed"),
        ("schema", "sensei.autofix-request/2"),
        ("effects", ["propose", "publish"]),
        ("head_ref", "-c"),
        ("head_ref", "x..y"),
        ("head_ref", "a/.b"),
        ("head_ref", "a.lock"),
        ("head_ref", "a/@{b"),
        ("repository", "a/.."),
        ("repository", "a/b\n"),
        ("behavior", "  "),
        ("behavior", "é" * 2049),
        ("model", "m\n"),
        ("model", " model"),
        ("model", "model name"),
        ("source_id", 3),
        ("source_kind", "issue_comment"),
    ],
)
def test_reject_invalid_even_when_rekeyed(field, value):
    request = {**fixture("request"), field: value}
    request["operation_key"] = operation_key(request)
    with pytest.raises(ReviewInputError):
        validate_request(request, now=1)


@pytest.mark.parametrize(
    "paths",
    [
        [".github/workflows/run.yml"],
        ["AGENTS.md"],
        ["src/claude.md"],
        ["../escape"],
        ["src/stock.py", "src/stock.py"],
        ["A", "a"],
        ["B", "A"],
        ["a", "a/sub"],
        ["stock*"],
        ["src/" + "a" * 256],
        ["src/gemini.MD"],
        ["docs/CODEOWNERS"],
        ["d/.git/config"],
        [f"file-{n:02}" for n in range(21)],
    ],
)
def test_reject_unsafe_scope(paths):
    req = fixture("request")
    req["files"] = [dict(req["files"][0], path=p) for p in paths]
    req["operation_key"] = operation_key(req)
    with pytest.raises(ReviewInputError):
        validate_request(req, now=1)


@pytest.mark.parametrize(
    "field",
    [
        "pull_request",
        "actor_id",
        "head_sha",
        "policy_sha256",
        "oracle_sha256",
        "finding_id",
        "result_sha256",
        "behavior",
        "configuration_sha256",
        "review_id",
    ],
)
def test_same_patch_cannot_transfer_authority(field):
    args = arguments()
    p = seal_proposal(**args)
    req = args["request"]
    req[field] = req[field] + 1 if type(req[field]) is int else "a" * len(req[field])
    req["operation_key"] = operation_key(req)
    with pytest.raises(ReviewInputError):
        open_proposal(canonical(p), expected_digest=p["proposal_digest"], **args)


@pytest.mark.parametrize(
    "field",
    [
        "patch",
        "key",
        "review_build_sha256",
        "code_build_sha256",
        "expected_digest",
        "mac_sha256",
        "unknown",
        "now",
        "native_result",
        "before",
        "after",
        "mode",
        "unchanged",
        "tree",
        "oracle",
        "environment",
        "run",
        "identity",
        "provider",
        "validity",
        "baseline_status",
    ],
)
def test_tamper_or_mismatch(field):
    args = arguments()
    p = seal_proposal(**args)
    expected = p["proposal_digest"]
    ver = args["verification"]
    if field in {"review_build_sha256", "code_build_sha256"}:
        args[field] = "a" * 64
    elif field == "key":
        args["key"] = b"k" * 32
    elif field == "patch":
        args["patch"] += b"\n"
    elif field == "expected_digest":
        expected = args["result"]["patch_sha256"]
    elif field == "mac_sha256":
        p["mac_sha256"] = "f" * 64
    elif field == "unknown":
        p["body"]["approved"] = True
    elif field == "now":
        args["now"] = args["request"]["expires_at"]
    elif field == "native_result":
        args["result"]["proposal_sha256"] = "b" * 64
    elif field == "before":
        ver["baseline"]["verdict"] = "pass"
    elif field == "after":
        ver["candidate"]["reason"] = "unrelated_failure"
    elif field == "mode":
        ver["candidate_files"][0]["mode"] = "100755"
    elif field == "unchanged":
        ver["candidate_files"][0]["blob_sha"] = args["request"]["files"][0]["blob_sha"]
    elif field == "tree":
        ver["tree_sha"] = args["request"]["tree_sha"]
    elif field == "oracle":
        ver["oracle_sha256"] = digest("other")
    elif field == "environment":
        ver["environment_sha256"] = digest("other")
    elif field == "run":
        ver["run_id"] = "ff" + ver["run_id"][2:]
    elif field == "identity":
        args["result"]["provenance"]["model"] += "-other"
    elif field == "provider":
        args["result"]["provenance"]["provider"] = "antigravity"
    elif field == "validity":
        ver["status"] = "failed"
    elif field == "baseline_status":
        args["baseline"]["status"] = "disputed"
        redigest(args["baseline"])
    redigest(ver)
    with pytest.raises(ReviewInputError):
        open_proposal(json.dumps(p).encode(), expected_digest=expected, **args)


def test_out_of_scope_even_if_digest_agrees():
    for patch in (
        PATCH.replace(b"stock.py", b"other.py"),
        b"\xff",
        PATCH + b"x" * 131072,
    ):
        args = arguments()
        args["patch"] = patch
        h = hashlib.sha256(patch).hexdigest()
        args["result"]["patch_sha256"] = args["verification"]["patch_sha256"] = h
        redigest(args["verification"])
        with pytest.raises(ReviewInputError):
            seal_proposal(**args)


def test_no_grant_for_disputed_or_held():
    args = arguments()
    baseline = args["baseline"]
    baseline.update(status="disputed")
    baseline["baseline"].update(verdict="pass", reason="expected_behavior")
    redigest(baseline)
    validate_verification(baseline, args["request"], now=1)
    result = args["result"]
    result.update(
        state="held", reason="uncertain_effect", patch_sha256=None, proposal_sha256=None
    )
    validate_result(result, args["request"], now=1)
    with pytest.raises(ReviewInputError):
        seal_proposal(**args)
    result["patch_sha256"] = "a" * 64
    with pytest.raises(ReviewInputError):
        validate_result(result, args["request"], now=1)
