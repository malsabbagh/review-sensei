"""Read back #822's actual disposable commit through the installed #823 CLI.

Imported by the isolated publication qualifier. GitHub responses are synthetic.
No HTTP server, credentials, model, new commit or workflow is needed here.
"""

from __future__ import annotations

import hmac
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

from autofix_status import History
from qualify_autofix_preview import git
from review_sensei_github.autofix_status import _QUERY
from review_sensei_github.autofix_status_bundle import write_status_bundle

from review_sensei.autofix import private
from review_sensei.autofix.contract import canonical, digest, parse_document
from review_sensei.autofix.installed import sha


def _signed(path, key, domain):
    raw = private.read(path)
    document = parse_document(raw)
    assert raw == canonical(document)
    expected = hmac.digest(key, domain + canonical(document["body"]), "sha256").hex()
    assert hmac.compare_digest(document["mac_sha256"], expected)
    return document


def _metadata():
    # Chosen by the test operator before observation. Never inherit policy,
    # approval, workflow or reader identity from the publisher's reply.
    return dict(
        pull_request_id=147,
        reader_id=999,
        base_ref="main",
        review_workflow_id=7,
        require_signature=False,
        require_dco=False,
        signoff_sha256=None,
        coauthor_sha256=None,
        code_owner_ids=[10],
        require_last_push_approval=True,
        required_checks=[
            dict(kind="ci", name="Unit", app_id=555, workflow_id=8, target="head"),
            dict(kind="qa", name="QA", app_id=555, workflow_id=9, target="head"),
        ],
    )


def _wire(path, response, *, query=None):
    raw = b"" if query is None else json.dumps(query, separators=(",", ":")).encode()
    return dict(
        method="GET" if query is None else "POST",
        path=path,
        body_sha256=sha(raw),
        status=200,
        response=response,
    )


def _transcript(temp, request, receipt):
    # Only the synthetic reader and actor shapes come from the existing #823
    # history. Its approvals, push, workflow runs and checks never enter this lane.
    history = History()
    owner = history.pr["base"]["repo"]["owner"]
    reviewer = history.reviews[0]["user"]
    repo = dict(id=101, full_name="example/rules", owner=owner)
    assert (
        request["repository"] == repo["full_name"]
        and request["repository_id"] == repo["id"]
    )
    assert request["pull_request"] == 42 and request["head_ref"] == "feature/rules"
    head, old, base = receipt["commit_sha"], request["head_sha"], request["base_sha"]
    receiver = temp / "receiver.git"

    def resolve(ref):
        return git(receiver, "rev-parse", "--verify", ref).decode().strip()

    assert resolve("refs/heads/feature/rules") == head
    assert resolve("refs/heads/main") == base
    assert resolve(old + "^{tree}") == request["tree_sha"]
    tree, parent, message = (
        git(receiver, "show", "-s", "--format=%T%n%P%n%B", head).decode().split("\n", 2)
    )
    assert parent == old and tree == receipt["tree_sha"]
    assert (
        receipt["publisher_id"] == receipt["author_id"] == receipt["committer_id"] == 41
    )
    assert (
        receipt["signature"] == "unsigned"
        and receipt["dco"] == "absent"
        and receipt["coauthor_id"] is None
    )
    pr = dict(
        id=147,
        number=42,
        state="open",
        draft=False,
        user=history.pr["user"],
        base=dict(sha=base, ref="main", repo=repo),
        head=dict(sha=head, ref="feature/rules", repo=repo),
    )
    old_commit = dict(sha=old, commit={"tree": {"sha": request["tree_sha"]}})
    new_commit = dict(
        sha=head,
        parents=[{"sha": parent}],
        author={"id": 41},
        committer={"id": 41},
        commit=dict(
            tree={"sha": tree},
            message=message,
            verification={"verified": False, "reason": "unsigned"},
        ),
    )
    reviews = [
        dict(id=request["review_id"], user=reviewer, state="COMMENTED", commit_id=old)
    ]
    graph = dict(
        fullDatabaseId="147",
        number=42,
        headRefOid=head,
        baseRefOid=base,
        reviewDecision="REVIEW_REQUIRED",
        mergeStateStatus="BLOCKED",
        potentialMergeCommit=None,
        mergeQueueEntry=None,
        reviewThreads=dict(
            totalCount=1,
            nodes=[{"id": "original", "isResolved": False}],
            pageInfo={"hasNextPage": False, "endCursor": None},
        ),
    )
    assert _QUERY.startswith("query ") and "mutation" not in _QUERY
    query = dict(
        query=_QUERY, variables=dict(owner="example", name="rules", pr=42, after=None)
    )
    root = "/repos/example/rules"
    subject = _wire(root + "/pulls/42", pr)
    snapshot = [
        subject,
        _wire(
            root + "/pulls?state=open&sort=created&direction=asc&per_page=100&page=1",
            [pr],
        ),
        _wire(root + "/commits/" + old, old_commit),
        _wire(root + "/commits/" + head, new_commit),
        _wire(root + "/events?per_page=100&page=1", []),
        _wire(root + "/pulls/42/reviews?per_page=100&page=1", reviews),
        _wire(
            "/graphql",
            {"data": {"repository": {"databaseId": 101, "pullRequest": graph}}},
            query=query,
        ),
        _wire(
            root + f"/actions/runs?head_sha={head}&per_page=100&page=1",
            {"total_count": 0, "workflow_runs": []},
        ),
        _wire(
            root + f"/commits/{head}/check-runs?filter=all&per_page=100&page=1",
            {"total_count": 0, "check_runs": []},
        ),
    ]
    return {"requests": [_wire("/user", history.reader), *snapshot, *snapshot, subject]}


def _run(folder, pinned, head, key, *, expected):
    cli = Path(sys.executable).with_name("review-sensei-github")
    process = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            cli,
            "autofix-status",
            "--evidence",
            folder,
            "--expect-sha256",
            pinned,
            "--expect-head",
            head,
            "--receipt-key-file",
            key,
        ],
        cwd=folder.parent,
        env={"PATH": os.defpath},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=20,
    )
    assert process.returncode == expected and not process.stderr, (
        "autofix-status",
        process.returncode,
    )
    assert (
        os.fsencode(folder.parent) not in process.stdout
        and b"mac_sha256" not in process.stdout
    )
    report = parse_document(process.stdout)
    assert report["canary_qualified"] is False and report["authorized_effects"] == []
    assert "links" not in report
    return report


def _inventory(folder):
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert {p.name for p in folder.iterdir()} == {
        "status.json",
        "request.json",
        "verification.json",
        "authorization.json",
        "publication.json",
        "responses.json",
    }
    retained = {}
    for path in folder.iterdir():
        info = path.lstat()
        assert stat.S_IMODE(info.st_mode) == 0o400
        retained[path.name] = (info.st_ino, info.st_mtime_ns, sha(private.read(path)))
    return retained


def observe(temp: Path, root: Path, report: dict) -> dict:
    """Verify the original private export twice. Return only sanitized evidence."""
    if not __debug__ or not sys.flags.isolated or sys.prefix == sys.base_prefix:
        raise RuntimeError("Use the qualification environment with python -IB")
    assert report["state"] == "confirmed" and report["qualification"] == "synthetic"
    retained = root / "publication"
    key = root / "publisher/receipt.key"
    seal = private.read(root / "seal.key", maximum=32)
    result = private.reopen(retained / "result.json", seal)
    proposal = _signed(
        retained / "proposal.json", seal, b"reviewsensei:autofix-proposal:v1\0"
    )
    authorization = _signed(
        retained / "authorization.json",
        private.read(root / "publisher/authorization.key", maximum=64),
        b"reviewsensei:autofix-publish:v1\0",
    )
    proof = result["receipt"]
    body = proof["body"]
    request = proposal["body"]["request"]
    assert body["qualification"] == "synthetic" and body["route"] == "local"
    assert body["source_kind"] == "cli" and body["actor_id"] == 99
    assert proof["receipt_digest"] == report["receipt_digest"] == digest(body)
    assert body["commit_sha"] == report["commit_sha"] == result["observed_head_sha"]
    assert (
        body["proposal_digest"]
        == report["proposal_digest"]
        == proposal["proposal_digest"]
    )
    transcript = _transcript(temp, request, body)
    folder = temp / "independent-status"
    options = dict(
        destination=folder,
        metadata=_metadata(),
        proposal=proposal,
        authorization=authorization,
        result=result,
        receipt_key_file=key,
        responses=transcript,
    )
    pinned = write_status_bundle(**options)
    before = _inventory(folder)
    assert before["status.json"][2] == pinned and before["publication.json"][
        2
    ] == digest(proof)
    assert before["request.json"][2] == digest(request)
    assert before["verification.json"][2] == digest(proposal["body"]["verification"])
    assert before["authorization.json"][2] == digest(authorization)
    assert before["responses.json"][2] == digest(transcript)
    manifest = parse_document(private.read(folder / "status.json"))
    assert (
        manifest["fixture_sha256"] == digest(transcript)
        and manifest["reader_id"] == 999
    )
    head = body["commit_sha"]
    first = _run(folder, pinned, head, key, expected=1)
    assert first["qualification"] == "synthetic" and first["state"] == "pending"
    assert first["head"] == head and first["original_head"] == request["head_sha"]
    assert first["receipt_digest"] == report["receipt_digest"]
    assert first["proposal_digest"] == report["proposal_digest"]
    assert first["reader_id"] == 999 and first["confirmation_actor_id"] == 99
    gates = first["gates"]
    assert (
        gates["publication"]["state"] == "observed"
        and gates["publication"]["tree_sha"] == body["tree_sha"]
    )
    missing = {
        "trigger": "push_event_not_observed",
        "native_review": "native_approval_missing",
        "review_workflow": "workflow_trigger_missing",
        "app_check": "check_missing",
        "ci_0": "workflow_trigger_missing",
        "qa_1": "workflow_trigger_missing",
        "threads": "open_review_threads",
        "protections": "repository_protections_outstanding",
        "owner": "owner_review_required",
        "code_owners": "code_owner_review_required",
        "last_push": "independent_review_required",
    }
    for gate, reason in missing.items():
        assert gates[gate]["state"] == "pending" and gates[gate]["reason"] == reason, (
            gate
        )
    assert first["reason"] == missing["trigger"]
    assert write_status_bundle(**options) == pinned
    assert _run(folder, pinned, head, key, expected=1) == first
    stale = _run(folder, pinned, request["head_sha"], key, expected=2)
    assert (
        stale["state"] == "unknown" and stale["reason"] == "unexpected_published_head"
    )
    assert before == _inventory(folder)
    return dict(
        state=first["state"],
        qualification="synthetic",
        reason=first["reason"],
        receipt_digest=first["receipt_digest"],
        manifest_sha256=pinned,
        report_sha256=digest(first),
        transcript_reads=len(transcript["requests"]),
        pending_gates=missing,
        stale_head_rejected=True,
        replay_unchanged=True,
        private_export_verified=True,
        canary_qualified=False,
        authorized_effects=[],
    )
