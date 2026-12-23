"""Exercise v6's explicit synthetic handler across fresh installed processes."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from review_sensei_github.autofix_enrollment import load_enrollment

from review_sensei.autofix import private
from review_sensei.autofix.admission import CodeIdentity
from review_sensei.autofix.contract import canonical
from review_sensei.autofix.installed import sha

HERE = Path(__file__).resolve().parent
sys.path[0:0] = [str(HERE), str(HERE.parent / "github")]
from qualify_autofix_preview import artifacts, git, invoke, setup  # noqa: E402
from test_v6_autofix_ingress import hosted_event  # noqa: E402


def register(root, gh, paths, *, action="propose"):
    now = int(time.time())
    en = load_enrollment(root, now=now)
    assert en.synthetic and en.grant.execution == "hosted"
    route = CodeIdentity(
        "codex", "synthetic-model", paths["document"]["configuration_sha256"]
    )
    request = gh.admit(
        hosted=True, now=now, **({} if action == "propose" else {"action": action})
    ).request(route, now=now)
    paths["case"].write_bytes(
        canonical(
            {
                k: v
                for k, v in request.items()
                if k not in ("operation_key", "source_id", "source_sha256")
            }
        )
    )
    registration = en.code.command(
        [
            "autofix-host",
            "register",
            "--controller",
            str(paths["controller"]),
            "--review-service",
            str(paths["service"]),
            "--case",
            str(paths["case"]),
            "--repository",
            str(paths["repository"]),
            "--oracle",
            str(paths["oracle"]),
            "--fixture",
        ],
        key=None,
        hosted=True,
    )
    private.record(
        root / "host.json",
        en.key,
        {
            "schema": "sensei.autofix-host-enrollment/1",
            "control_sha256": en.control_sha256,
            "controller": str(paths["controller"]),
            "service": str(paths["service"]),
            "controller_id": registration["data"]["controller_id"],
        },
    )
    return en


def workflow(root, gh, job, *, comment=None):
    work = root.parent / job
    work.mkdir(mode=0o700)
    comment = comment or gh.comment
    _, env = hosted_event(
        work,
        repository=gh.scope.repository,
        repository_id=gh.scope.repository_id,
        pull_request=gh.scope.pull_request,
        actor_login=comment["user"]["login"],
        actor_id=comment["user"]["id"],
        comment_id=comment["id"],
        body=comment["body"],
        created_at=comment["created_at"],
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-IB",
            "-m",
            "review_sensei_github.autofix_hosted",
            "--fixture",
            "--enrollment",
            root,
        ],
        cwd=work,
        env=env | {"PATH": os.defpath},
        capture_output=True,
        timeout=150,
    )
    assert proc.returncode == 0 and not proc.stderr and not proc.stdout
    output = (work / "output").read_text()
    summary = (work / "summary").read_text()
    assert output.startswith(
        "enabled=false\ncredential=\nrunner_kind=\nartifacts=none\n"
    )
    assert all(
        value not in output + summary
        for value in (
            "rules.json",
            "never-print-this-source",
            comment["user"]["login"],
            str(root),
            "The rule allows too few attempts.",
            "synthetic-model",
            "feature/rules",
        )
    )
    return output, summary


def qualify(args, temp, *, dispute):
    root, gh, paths, data = setup(temp, args, hosted=True, dispute=dispute)
    refs = git(paths["repository"], "show-ref")
    en = register(root, gh, paths)
    assert invoke(root, "doctor")["state"] == "ready"
    calls = temp / "code/calls"
    invalid = gh.comment | {"id": 9999}
    rejected = workflow(root, gh, "stale", comment=invalid)[0]
    assert any("autofix_state=" + state in rejected for state in ("refused", "held"))
    assert not calls.exists() and not (root / "source.json").exists()
    output, summary = workflow(root, gh, "first")
    state = "disputed" if dispute else "preview_ready"
    assert "autofix_state=" + state in output and gh.head in summary, output
    assert workflow(root, gh, "replay") == (output, summary)
    proposal = None
    if dispute:
        assert not calls.exists() and "Proposal digest" not in summary
    else:
        match = re.search(r"Proposal digest .([a-f0-9]{64}).", summary)
        assert match is not None
        proposal = match[1]
        target = temp / "verified.patch"
        copy = invoke(
            root,
            "inspect",
            "--proposal",
            proposal,
            "--expect-head",
            gh.head,
            "--output",
            target,
        )
        assert copy["private_copy"] and copy["patch_sha256"] == sha(
            private.read(target)
        )
        assert calls.read_text() == "one\n"
    assert git(paths["repository"], "status", "--porcelain") == b""
    assert git(paths["repository"], "show-ref") == refs
    en.code.command(
        ["autofix-host", "revoke", "--controller", str(paths["controller"])],
        key=None,
        hosted=True,
    )
    assert "autofix_state=held" in workflow(root, gh, "revoked")[0]
    assert (not calls.exists()) if dispute else calls.read_text() == "one\n"
    return {
        "state": state,
        "event": "issue_comment",
        "head_sha": gh.head,
        "disposable_jobs": 4,
        "recovered_across_processes": True,
        "private_export_checked": not dispute,
        "proposal_digest": proposal,
        "fixture_submissions": int(not dispute),
        "revoked": "held",
        "checkout_and_refs_unchanged": True,
        "review_build_sha256": data["review_build_sha256"],
        "github_build_sha256": data["github_build_sha256"],
        "code_build_sha256": data["code"]["build_sha256"],
        "live_qualified": False,
    }


def main():
    args = artifacts().parse_args()
    for dispute in (False, True):
        with tempfile.TemporaryDirectory() as work:
            print(
                json.dumps(
                    qualify(args, Path(work).resolve(), dispute=dispute), sort_keys=True
                ),
                flush=True,
            )


if __name__ == "__main__":
    main()
