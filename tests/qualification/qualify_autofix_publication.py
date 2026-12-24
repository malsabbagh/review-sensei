"""Installed, offline explicit publication. Run with the preview qualifier's five wheel and fixture flags."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from review_sensei.autofix import private
from review_sensei.autofix.contract import canonical, digest, parse_document
from review_sensei.autofix.installed import sha, verify_build

# These imports are the trusted Review qualification harness, never the PR checkout.
sys.path[:0] = [
    str(Path(__file__).resolve().parent),
    str(Path(__file__).resolve().parents[1] / "support"),
]
from autofix_publication import install_synthetic_publisher, install_synthetic_ready  # noqa: E402
from qualify_autofix_preview import artifacts, git, invoke, setup  # noqa: E402
from qualify_autofix_status import observe  # noqa: E402

# The installed Code interpreter executes these fixed test operations in
# separate processes. Only the first sees the original provider State.
_EXPORT = """
import sys
from code_sensei.autofix_publish_evidence import export_verified
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes, loads
item = loads(sys.stdin.buffer.read())
with Store(item["state"], _lookup_only=True) as store:
    record = export_verified(store, item["body"], repository=item["repo"],
        oracle=item["oracle"], evidence_key=bytes.fromhex(item["evidence_key"]))
sys.stdout.buffer.write(canonical_bytes(record))
"""

_REGISTER = """
import sys
from code_sensei.autofix_publish_contract import GRANT_DOMAIN, seal, subject
from code_sensei.autofix_publish_control import Controller
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes, digest, loads

item = loads(sys.stdin.buffer.read())
with Store(item["state"]) as store:
    folder = store.root / "autofix-publisher"
    folder.mkdir(mode=0o700)
    def stage(name, data):
        with (folder / name).open("xb") as stream:
            stream.write(data)
        (folder / name).chmod(0o400)
    for name, raw in item["roles"].items():
        stage(name + ".key", bytes.fromhex(raw))
    owner = Controller(store)
    selected = subject(item["authorization"], item["proposal"], owner.keys)
    profile = item["profile"] | {"store_uuid": store.store_uuid}
    grant = seal(item["observations"] | {"profile_sha256":digest(profile),
        "authorization_sha256":selected.authorization_sha256}, owner.keys.grant, GRANT_DOMAIN)
    stage("profile.json", canonical_bytes(profile))
    stage(selected.authorization_sha256 + ".grant", canonical_bytes(grant))
    stage(selected.auth["proposal_digest"] + ".postimages", canonical_bytes(item["postimages"]))
    current, observations, _, files = owner.prepare(selected)
    assert list(files) == ["rules.json"]
    owner.branch(selected, current).preflight(selected, current, observations)
sys.stdout.buffer.write(canonical_bytes(grant))
"""


def _owner(code, temp, program, inputs):
    with tempfile.TemporaryDirectory(dir=temp) as empty:
        proc = subprocess.run(
            [code.with_name("python"), "-IB", "-c", program],
            input=canonical(inputs),
            capture_output=True,
            cwd=empty,
            timeout=45,
            env={
                "HOME": empty,
                "PATH": os.defpath,
                "PYTHONSAFEPATH": "1",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
            },
        )
    if proc.returncode or proc.stderr:
        raise ValueError(
            "Installed synthetic evidence export failed"
            if program == _EXPORT
            else "Installed synthetic publication preflight failed"
        )
    return parse_document(proc.stdout)


def _receiver(temp, repo, gh):
    """Copy only fixture Git objects. No working tree, transport, hooks or alternates."""
    receiver = temp / "receiver.git"
    receiver.mkdir(mode=0o700)
    git(receiver, "init", "--bare", "--template=", "-b", "main")
    git(receiver, "config", "user.name", "Synthetic Receiver")
    git(receiver, "config", "user.email", "fixture@example.invalid")
    subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "index-pack", "--stdin"],
        input=git(repo, "pack-objects", "--all", "--stdout"),
        capture_output=True,
        cwd=receiver,
        check=True,
        timeout=15,
        env={
            "PATH": os.defpath,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        },
    )
    for side in ("base", "head"):
        branch = gh.pr[side]
        git(
            receiver,
            "update-ref",
            "refs/heads/" + branch["ref"],
            branch["sha"],
            "0" * 40,
        )
    return receiver


def _register(args, root, gh, paths, roles, state, receiver, preview, inspected_at):
    retained = root / "publication"
    authorization = parse_document(private.read(retained / "authorization.json"))
    proposal = parse_document(private.read(retained / "proposal.json"))
    auth = authorization["body"]
    body = proposal["body"]
    request = body["request"]
    proof = body["verification"]
    (record,) = (root / "records").iterdir()
    assert private.read(record / "proposal.json") == canonical(proposal)
    ready = private.reopen(record / "ready.json", roles["proposal"])
    assert (
        ready["proposal_digest"]
        == preview["proposal_digest"]
        == proposal["proposal_digest"]
        == digest(body)
    )
    assert ready["previewed_at"] <= inspected_at <= auth["confirmed_at"]
    assert proof["patch_sha256"] == preview["patch_sha256"]
    assert auth["expected_head_sha"] == gh.head and auth["changed_paths"] == [
        "rules.json"
    ]
    assert auth["source_kind"] == "cli" and auth["push"] is True
    postimages = _owner(
        args.code_cli,
        root.parent,
        _EXPORT,
        dict(
            state=str(paths["state"]),
            repo=str(paths["repository"]),
            oracle=str(paths["oracle"]),
            body=body,
            evidence_key=roles["evidence"].hex(),
        ),
    )
    assert postimages["body"]["verification_digest"] == proof["digest"]
    assert json.loads(postimages["body"]["files"]["rules.json"]) == {
        "limit": 2,
        "strict": True,
    }
    current = int(time.time())
    fresh = gh.admit(
        action="apply", proposal_digest=preview["proposal_digest"], now=current
    )
    assert (
        fresh.source_sha256 == auth["source_sha256"]
        and fresh.actor_id == auth["actor_id"]
    )
    assert (
        fresh.scope.policy_digest() == auth["policy_sha256"]
        and fresh.evidence_sha256 == request["evidence_sha256"]
    )
    assert fresh.scope.head_sha == gh.head and fresh.base_sha == request["base_sha"]
    fence = root.parent / "fence"
    fence.mkdir(mode=0o700)
    profile = dict(
        schema="sensei.autofix-publisher/1",
        enabled=True,
        qualification="synthetic",
        route="local",
        expires_at=auth["expires_at"],
        repository_id=gh.repository["id"],
        repository=gh.repository["full_name"],
        policy_sha256=fresh.scope.policy_digest(),
        publisher_id=41,
        committer_id=41,
        signature_required=False,
        signature_qualified=False,
        dco_required=False,
        coauthor=None,
        credential=None,
        receiver=dict(
            path=str(receiver),
            signer=None,
            identity_sha256=sha(b"Synthetic Receiver <fixture@example.invalid>"),
        ),
        code_build_sha256=body["code_build_sha256"],
        review_build_sha256=body["review_build_sha256"],
        fence=str(fence),
        approval_sha256=digest({"synthetic_approval": digest(authorization)}),
        max_preflight_age_seconds=60,
    )
    observations = dict(
        schema="sensei.autofix-publish-grant/1",
        previewed_at=ready["previewed_at"],
        checked_at=current,
        expires_at=min(current + 300, auth["expires_at"]),
        actor_login=gh.permission["user"]["login"],
        review_active=True,
        source_unchanged=True,
        permission_current=gh.permission["permission"] == "write",
        publisher_eligible=True,
        policy_current=True,
        open=gh.pr["state"] == "open",
        protected=False,
        base_ref=gh.pr["base"]["ref"],
        default_ref=gh.repository["default_branch"],
        head_sha=gh.head,
        base_sha=gh.pr["base"]["sha"],
        head_repository_id=gh.pr["head"]["repo"]["id"],
        signoff=None,
        coauthor_id=None,
    )
    grant = _owner(
        args.code_cli,
        root.parent,
        _REGISTER,
        dict(
            state=str(state),
            roles={k: v.hex() for k, v in roles.items()},
            profile=profile,
            observations=observations,
            proposal=proposal,
            authorization=authorization,
            postimages=postimages,
        ),
    )
    install_synthetic_ready(
        root, authorization=authorization, grant=grant, postimages=postimages
    )
    return proof, postimages


def qualify(args, temp):
    assert args.code_cli.name == "code-sensei" and args.code_cli.parent.name == "bin"
    (location,) = (args.code_cli.parent.parent / "lib").glob(
        "python*/site-packages/code_sensei"
    )
    verify_build(
        location.parent,
        "code_sensei",
        args.code_wheel,
        sha(args.code_wheel.read_bytes()),
    )
    root, gh, paths, en = setup(temp, args, mode="explicit")
    repo = paths["repository"]
    before = git(repo, "show-ref")
    preview = invoke(
        root,
        "propose",
        "--pr",
        "example/rules#42",
        "--head",
        gh.head,
        "--finding",
        gh.label,
    )
    assert (
        preview["state"] == "preview_ready" and preview["qualification"] == "synthetic"
    )
    assert (
        preview["before"]["verdict"] == "failure"
        and preview["after"]["verdict"] == "pass"
    )
    subject = ["--proposal", preview["proposal_digest"], "--expect-head", gh.head]
    target = temp / "inspected.patch"
    inspected = invoke(root, "inspect", *subject, "--output", target)
    assert (
        inspected["private_copy"] is True
        and sha(private.read(target)) == preview["patch_sha256"]
    )
    inspected_at = int(time.time())
    calls = temp / "code/calls"
    assert calls.read_bytes() == b"one\n"
    receiver = _receiver(temp, repo, gh)
    branch = "refs/heads/" + gh.pr["head"]["ref"]
    original_refs = git(receiver, "show-ref")
    state = temp / "publisher-state"
    state.mkdir(mode=0o700)
    roles = {
        role: hashlib.sha256(("synthetic fixture " + role).encode()).digest()
        for role in ("authorization", "receipt", "evidence", "grant")
    }
    roles["proposal"] = private.read(root / "seal.key", maximum=32)
    controls = install_synthetic_publisher(
        root,
        state_dir=state,
        authorization_key=roles["authorization"],
        receipt_key=roles["receipt"],
    )
    assert (
        invoke(root, "apply", *subject, status=2)["reason"] == "autofix_invalid_command"
    )
    assert not private.exists(root / ".confirmation") and not private.exists(
        root / "publication"
    )
    command = ["apply", *subject, "--push"]
    held = invoke(root, *command, status=2)
    assert held["state"] == "held" and held["reason"] == "autofix_publisher_not_ready"
    assert not private.exists(root / ".publication-attempt") and not private.exists(
        root / "publication/dispatch.json"
    )
    assert git(receiver, "show-ref") == original_refs and calls.read_bytes() == b"one\n"
    proof, postimages = _register(
        args, root, gh, paths, roles, state, receiver, preview, inspected_at
    )
    confirmed = invoke(root, *command)
    assert confirmed["state"] == "confirmed" and confirmed["current"] is True
    assert confirmed["qualification"] == "synthetic" and confirmed["recovered"] is False
    assert (
        confirmed["review"] == confirmed["ci"] == "pending"
        and confirmed["native_approval"] == "unobserved"
    )
    assert (
        confirmed["proposal_digest"]
        == held["proposal_digest"]
        == preview["proposal_digest"]
    )
    assert confirmed["authorization_sha256"] == held["authorization_sha256"]
    assert (
        confirmed["actor_id"] == 99
        and confirmed["publisher_id"] == confirmed["committer_id"] == 41
    )
    assert confirmed["signature"] == "unsigned" and confirmed["dco"] == "absent"
    assert confirmed["coauthor_id"] is None and confirmed["merged"] is False
    commit = confirmed["commit_sha"]
    assert git(receiver, "rev-parse", branch).decode().strip() == commit
    assert git(receiver, "rev-list", "--parents", "-1", commit).decode().split() == [
        commit,
        gh.head,
    ]
    assert (
        git(receiver, "rev-parse", commit + "^{tree}").decode().strip()
        == proof["tree_sha"]
    )
    assert (
        git(receiver, "show", commit + ":rules.json")
        == postimages["body"]["files"]["rules.json"].encode()
    )
    control = root / "publisher/control.json"
    control.rename(root / "publisher/retired.json")
    private.create(control, canonical(controls | {"enabled": False}))
    other = invoke(
        root,
        "apply",
        "--proposal",
        digest("other"),
        "--expect-head",
        gh.head,
        "--push",
        status=2,
    )
    assert other["state"] in ("refused", "held") and not other.get("commit_sha")
    recovered = invoke(root, *command)
    assert recovered == confirmed | {"recovered": True}
    assert invoke(root, "reconcile", *subject) == recovered
    assert git(receiver, "rev-list", "--count", gh.head + ".." + branch) == b"1\n"
    assert git(repo, "show-ref") == before and git(repo, "status", "--porcelain") == b""
    assert calls.read_bytes() == b"one\n"
    return dict(
        status=observe(temp, root, confirmed),
        state="confirmed",
        qualification="synthetic",
        live_qualified=False,
        head_sha=gh.head,
        commit_sha=commit,
        tree_sha=proof["tree_sha"],
        proposal_digest=preview["proposal_digest"],
        receipt_digest=confirmed["receipt_digest"],
        postimages_sha256=digest(postimages),
        fixture_submissions=1,
        receiver_commits=1,
        held_before_registration=True,
        explicit_push_required=True,
        changed_proposal_rejected=True,
        disabled_readback=True,
        checkout_and_refs_unchanged=True,
        review=confirmed["review"],
        ci=confirmed["ci"],
        native_approval=confirmed["native_approval"],
        review_build_sha256=en["review_build_sha256"],
        github_build_sha256=en["github_build_sha256"],
        code_build_sha256=en["code"]["build_sha256"],
    )


def main():
    args = artifacts().parse_args()
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(qualify(args, Path(temp).resolve()), sort_keys=True))


if __name__ == "__main__":
    main()
