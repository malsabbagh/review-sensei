"""Private, synthetic publisher fixture. No Code install, remote or model required."""

from __future__ import annotations

import hashlib
import hmac
import sys
from dataclasses import replace
from pathlib import Path

from review_sensei.autofix.admission import Admission, CodeIdentity, RepairScope
from review_sensei.autofix.contract import canonical, digest, parse_document
from review_sensei.autofix.publish import PublisherEnrollment
from review_sensei.schemas import validate_public_document

GOLDEN = (
    Path(__file__).resolve().parents[1]
    / "fixtures/schemas/golden/autofix-proposal.json"
)
NOW = 1000
COMMIT = "7" * 40


def signed(body, key, domain, label=None):
    frame = {
        "body": body,
        "mac_sha256": hmac.digest(key, domain + canonical(body), "sha256").hex(),
    }
    if label:
        frame[label] = digest(body)
    return frame


def installer(directory, script):
    path = directory / "code-sensei"
    path.write_text(
        f"#!{Path(sys.executable).resolve()} -I\n" + script, encoding="utf-8"
    )
    path.chmod(0o700)
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


BRIDGE = """
import json, os, pathlib, sys
env = dict(os.environ)
# CoreFoundation can supply this after exec even with an empty parent environment.
if sys.platform == "darwin":
    env.pop("__CF_USER_TEXT_ENCODING", None)
assert env == {
    "HOME": str(pathlib.Path.cwd()),
    "PATH": os.defpath,
    "LC_ALL": "C",
    "PYTHONNOUSERSITE": "1",
    "PYTHONSAFEPATH": "1",
    "PYTHONDONTWRITEBYTECODE": "1",
}
assert sys.argv[1] == "--state-dir"
state = pathlib.Path(sys.argv[2])
assert pathlib.Path.cwd() == pathlib.Path(os.environ['HOME'])
assert sys.argv[3] == "autofix-publish"
assert sys.argv[4] in ("apply", "read")
assert sys.argv[5:9:2] == ["--authorization", "--proposal"]
assert sys.argv[9:] == (["--json", "--push"] if sys.argv[4]=="apply" else ["--json"])
for i in (6, 8):
    path = pathlib.Path(sys.argv[i])
    assert path.stat().st_mode & 0o077 == 0
    assert path.parent == pathlib.Path.cwd()
    assert path.read_bytes() == (state / path.name).read_bytes()
with (state / "calls").open("a") as log:
    print(sys.argv[4], file=log)
print((state / "response").read_text())
"""


def scenario(tmp_path, *, mode="explicit", hosted=False, script=BRIDGE):
    directory = tmp_path.resolve()
    tool, tool_hash = installer(directory, script)
    state = directory / "state"
    state.mkdir(mode=0o700)
    body = parse_document(GOLDEN.read_bytes())["body"]
    r = body["request"]
    scope = RepairScope(
        r["repository"],
        r["repository_id"],
        r["pull_request"],
        r["head_sha"],
        r["review_id"],
        r["result_sha256"],
        r["finding_id"],
        r["files"][0]["path"],
        (),
        r["behavior"],
        r["oracle_sha256"],
        NOW + 3600,
        r["diff_sha256"],
        "6" * 40,
        "7" * 64,
        "8" * 64,
        "9" * 64,
        enabled=True,
        mode=mode,
    )
    route = CodeIdentity(r["provider"], r["model"], r["configuration_sha256"])
    initial = Admission(
        scope,
        r["head_ref"],
        r["base_sha"],
        r["merge_base_sha"],
        r["tree_sha"],
        r["evidence_sha256"],
        r["actor_id"],
        10 if hosted else None,
        r["source_sha256"],
        tuple((f["path"], f["mode"], f["blob_sha"]) for f in r["files"]),
    )
    request = initial.request(route, now=NOW - 50)
    body["request"] = request
    for row in (body["result"], body["verification"]):
        row.update(
            request_sha256=digest(request), operation_key=request["operation_key"]
        )
    proof = body["verification"]
    proof["digest"] = digest({k: v for k, v in proof.items() if k != "digest"})
    owner = PublisherEnrollment(
        tool,
        tool_hash,
        state,
        "hosted" if hosted else "local",
        "synthetic",
        body["review_build_sha256"],
        body["code_build_sha256"],
        41,
        42,
        b"p" * 32,
        b"a" * 32,
        b"r" * 32,
        NOW + 1800,
        False,
        False,
        enabled=True,
    )
    proposal = signed(
        body,
        owner.proposal_key,
        b"reviewsensei:autofix-proposal:v1\0",
        "proposal_digest",
    )
    validate_public_document(proposal, "autofix-proposal")
    confirmation = replace(
        initial,
        actor_id=71,
        source_id=11 if hosted else None,
        source_sha256=digest("fresh"),
    )
    explicit = dict(
        enrollment=owner,
        proposal=proposal,
        admission=confirmation,
        expected_digest=proposal["proposal_digest"],
        expected_head=scope.head_sha,
        previewed_at=NOW - 10,
        confirmed_at=NOW - 5,
        now=NOW,
        push=True,
    )
    return explicit, initial, route


def response(owner, authorization):
    auth = authorization["body"]
    body = {
        k: auth[k]
        for k in (
            "operation_key",
            "proposal_digest",
            "request_sha256",
            "verification_digest",
            "repository",
            "repository_id",
            "pull_request",
            "head_ref",
            "expected_head_sha",
            "tree_sha",
            "policy_sha256",
            "actor_id",
            "source_kind",
            "source_id",
            "source_sha256",
            "route",
        )
    }
    body.update(
        schema="sensei.autofix-publication/1",
        authorization_sha256=digest(authorization),
        publisher_id=41,
        author_id=41,
        committer_id=42,
        qualification="synthetic",
        signature="unsigned",
        dco="absent",
        coauthor_id=None,
        code_role="implementation",
        commit_sha=COMMIT,
        recorded_at=NOW,
    )
    receipt = signed(
        body,
        owner.receipt_key,
        b"codesensei:autofix-publication:v1\0",
        "receipt_digest",
    )
    data = dict(
        schema="sensei.autofix-publish-result/1",
        status="confirmed",
        reason=None,
        operation_key=auth["operation_key"],
        proposal_digest=auth["proposal_digest"],
        expected_head_sha=auth["expected_head_sha"],
        observed_head_sha=COMMIT,
        current=True,
        receipt=receipt,
    )
    return dict(
        kind="command_result",
        schema_version="1.0",
        command="autofix-publish",
        operation_key=auth["operation_key"],
        ok=True,
        disposition="observed",
        run_id=None,
        run_revision=None,
        state=None,
        data=data,
        errors=[],
        warnings=[],
        next_actions=[],
        extensions={},
    )


def install_response(owner, authorization, proposal):
    envelope = response(owner, authorization)
    for name, obj in (
        ("authorization.json", authorization),
        ("proposal.json", proposal),
        ("response", envelope),
    ):
        (owner.state_dir / name).write_bytes(canonical(obj))
    return envelope["data"]
