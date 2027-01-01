"""Run the installed, synthetic one-command handler without a publisher grant."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from review_sensei_github.autofix_publisher_control import load_publisher

from review_sensei.autofix import private
from review_sensei.autofix.contract import digest, parse_document

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "github"), str(HERE.parent / "support")]
from autofix_publication import install_synthetic_publisher  # noqa: E402
from qualify_autofix_hosted import register, workflow  # noqa: E402
from qualify_autofix_preview import artifacts, git, invoke, setup  # noqa: E402
from test_autofix_delegation_control import install_synthetic_delegation  # noqa: E402


def qualify(args, temp, *, dispute):
    root, gh, paths, _ = setup(
        temp, args, hosted=True, mode="apply", dispute=dispute, direct=True
    )
    refs = git(paths["repository"], "show-ref")
    en = register(root, gh, paths, action="direct")
    state = temp / "publisher-state"
    state.mkdir(mode=0o700)
    install_synthetic_publisher(
        root,
        state_dir=state,
        authorization_key=os.urandom(32),
        receipt_key=os.urandom(32),
        committer_id=42,
        route="hosted",
    )
    calls = temp / "code/calls"
    missing = workflow(root, gh, "missing-opt-in")[0]
    assert "autofix_state=held" in missing and not calls.exists()
    assert not private.exists(root / "source.json")
    issued = int(datetime.fromisoformat(gh.comment["created_at"]).timestamp())
    install_synthetic_delegation(
        root,
        enrollment=load_publisher(root),
        actor_id=gh.source.actor_id,
        key=os.urandom(32),
        now=issued,
    )
    first = workflow(root, gh, "first")
    assert workflow(root, gh, "duplicate") == first
    initial = private.reopen(root / "delegated.json", en.key)
    assert initial["body"]["confirmed_at"] == issued
    assert initial["body"]["effects"] == ["propose", "publish"]
    proposal = None
    if dispute:
        assert "autofix_state=disputed" in first[0], first[0]
        assert not private.exists(root / "publication")
    else:
        assert "autofix_reason=publisher_not_ready" in first[0], first[0]
        auth = parse_document(private.read(root / "publication/authorization.json"))[
            "body"
        ]
        assert auth["source_kind"] == "delegated_issue_comment"
        assert auth["source_id"] == gh.source.comment_id
        assert auth["delegation_sha256"] == digest(initial)
        assert auth["confirmed_at"] == issued and "previewed_at" not in auth
        proposal = auth["proposal_digest"]
        evidence = invoke(
            root,
            "inspect",
            "--expect-head",
            gh.head,
            "--proposal",
            proposal,
            "--output",
            temp / "candidate.patch",
        )
        assert evidence["proposal_digest"] == proposal
        assert (
            "autofix_state=held"
            in workflow(root, gh, "new-comment", comment=gh.comment | {"id": 909})[0]
        )

    private.create(root / "delegation/disabled", b"")
    revoked = workflow(root, gh, "revoked")[0]
    assert "autofix_state=held" in revoked
    assert not private.exists(root / ".publication-attempt")
    assert (not calls.exists()) if dispute else calls.read_bytes() == b"one\n"
    assert git(paths["repository"], "show-ref") == refs
    assert not list(state.iterdir())
    return dict(
        evidence="synthetic",
        event="issue_comment",
        replay_identical=True,
        missing_opt_in_held=True,
        dispute=dispute,
        proposal=proposal,
        fixture_submissions=0 if dispute else 1,
        publisher_dispatches=0,
        disabled_held=True,
        live_qualified=False,
    )


def main():
    args = artifacts().parse_args()
    for dispute in (False, True):
        with tempfile.TemporaryDirectory() as directory:
            print(
                json.dumps(
                    qualify(args, Path(directory).resolve(), dispute=dispute),
                    sort_keys=True,
                ),
                flush=True,
            )


if __name__ == "__main__":
    main()
