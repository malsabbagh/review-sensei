"""Qualify default v6 autofix reservation from two independently pinned wheels.

Run the trusted helper with the clean wheel environment's Python outside the
checkout. Keep both original local wheel files available to the installer
metadata. No package, network dependency or account is provisioned here.

    python -I /trusted/tests/qualification/qualify_autofix_ingress.py \
        --core-wheel-sha256 HEX --github-wheel-sha256 HEX

The reusable plan shell runs unchanged. A local Git fixture pins the policy
revision. Stubs acknowledge the exact venv/pip commands without installing source.
Only normal routing controls get an inert string for a loopback HTTP fixture.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit
from zipfile import ZipFile

WORKFLOW = "152eaff95080b88c039528a795d00fc069ddb8c3d1889011d9e81271ca555212"
CALLER = "5a998a6413429999db474ef2c390a26ffbe6dc888d8ab93a20a8c081c3cda499"
HEAD = "a" * 40
REPO = "fixture/stock"
SENTINEL = "local-fixture-no-authority"
PRIVATE = "fixture-private-source"
PROPOSE = "@reviewsensei autofix propose RS-12ABCD"


class Unqualified(Exception):
    """Only static, credential-free failure reasons reach the operator."""


def require(condition, reason):
    if not condition:
        raise Unqualified(reason)


def pinned_package(project: str, pin: str) -> Path:
    package = project.replace("-", "_")
    dist = importlib.metadata.distribution(project)
    url = urlsplit(json.loads(dist.read_text("direct_url.json") or "{}").get("url", ""))
    require(
        url.scheme == "file" and not url.netloc and url.path.endswith(".whl"),
        "local wheel required",
    )
    wheel = Path(unquote(url.path))
    site = Path(dist.locate_file("")).resolve()
    root = site / package
    spec = importlib.util.find_spec(package)
    require(
        site.is_relative_to(Path(sys.prefix).resolve())
        and spec is not None
        and spec.origin == str(root / "__init__.py")
        and not root.is_symlink(),
        "isolated installation required",
    )
    with wheel.open("rb") as stream:
        require(
            hashlib.file_digest(stream, "sha256").hexdigest() == pin,
            "wheel pin mismatch",
        )
        stream.seek(0)
        with ZipFile(stream) as archive:
            members = [
                n
                for n in archive.namelist()
                if n.startswith(package + "/") and not n.endswith("/")
            ]
            installed = []
            for path in root.rglob("*"):
                require(not path.is_symlink(), "linked package member")
                if path.is_file() and "__pycache__" not in path.parts:
                    installed.append(path.relative_to(site).as_posix())
            require(
                members and sorted(members) == sorted(installed),
                "package members differ",
            )
            for name in installed:
                require(
                    (site / name).read_bytes() == archive.read(name),
                    "installed bytes differ",
                )
    return root


def plan_shell() -> str:
    path = (
        Path(__file__).resolve().parents[2] / ".github/workflows/review-sensei-v6.yml"
    )
    source = path.read_bytes()
    require(
        hashlib.sha256(source).hexdigest() == WORKFLOW,
        "workflow needs independent review",
    )
    # This byte-pinned source has one literal entry step. Avoid installing a YAML
    # parser into the clean consumer just for this offline check.
    content = source.decode("utf-8")
    prefix, entry = content.split("        id: entry\n")
    plan, rest = entry.split("\n  v6:\n")
    environment, script = plan.split("        run: |\n")
    require(
        "enabled: ${{ steps.entry.outputs.enabled }}" in prefix
        and "if: needs.plan.outputs.enabled == 'true' &&" in rest
        and "secrets." not in environment
        and script.rstrip().endswith(
            '"$python_bin" -I -m review_sensei_github.v6_workflow_event'
        ),
        "unrecognized planner wiring",
    )
    return textwrap.dedent(script)


def stub(path: Path, body: str) -> None:
    path.write_text(
        "#!/bin/bash\nset -euo pipefail\n" + textwrap.dedent(body), encoding="utf-8"
    )
    path.chmod(0o500)


def bootstrap(root: Path, caller: bytes) -> str:
    policy = root / "trusted-policy"
    workflow = policy / ".github/workflows/review-sensei-review.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_bytes(caller)
    (policy / ".reviewsensei.yml").write_text(
        "schema: 1\ninference:\n  backend: local-ollama\n  model: fixture-review\n"
        "github:\n  writes: false\n  mentions: true\n",
        encoding="utf-8",
    )

    def git(*args: str) -> str:
        return subprocess.check_output(
            [
                "git",
                "-c",
                "core.hooksPath=" + os.devnull,
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                *args,
            ],
            cwd=policy,
            timeout=15,
            text=True,
            env={
                "PATH": os.defpath,
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
            },
        ).strip()

    git("init", "-q", "-b", "main")
    git("add", ".reviewsensei.yml", ".github/workflows/review-sensei-review.yml")
    git("commit", "-q", "-m", "Offline trusted policy")
    revision = git("rev-parse", "HEAD")
    bin_dir = root / "bin"
    bin_dir.mkdir()
    stub(
        bin_dir / "git",
        """
        [[ "$#" == 4 && "$1" == "-C" && "$2" == "$POLICY_ROOT" && "$3" == rev-parse && "$4" == HEAD ]]
        echo "$GITHUB_SHA"
    """,
    )
    stub(
        bin_dir / "python",
        """
        [[ "$#" == 3 && "$1" == "-m" && "$2" == venv && "$3" == "$RUNNER_TEMP/v6-plan" ]]
        echo venv >> "$RUNNER_TEMP/bootstrap"
    """,
    )
    launcher = root / "runner/v6-plan/bin/python"
    launcher.parent.mkdir(parents=True)
    stub(
        launcher,
        """
        if [[ "$1" == -I ]]; then
          [[ "$#" == 3 && "$2" == -m && "$3" == review_sensei_github.v6_workflow_event ]]
          echo plan >> "$RUNNER_TEMP/bootstrap"
          exec "$PINNED_PYTHON" "$@"
        fi
        [[ "$#" == 5 && "$1" == -m && "$2" == pip && "$3" == install ]]
        [[ "$4" == "$GITHUB_WORKSPACE/v6-source" && "$5" == "$4/packages/python/review-sensei-github" ]]
        echo offline >> "$RUNNER_TEMP/bootstrap"
    """,
    )
    return revision


def run_case(root, shell, caller, body, reason):
    revision = bootstrap(root, caller)
    repo = {"id": 101, "full_name": REPO, "fork": False, "default_branch": "main"}
    actor = {"id": 21, "login": "fixture-member", "type": "User"}
    comment = {
        "id": 93,
        "body": body,
        "author_association": "MEMBER",
        "user": actor,
        "created_at": "2026-12-01T01:02:03Z",
        "updated_at": "2026-12-01T01:02:03Z",
    }
    pull = {
        "number": 42,
        "state": "open",
        "draft": False,
        "title": PRIVATE,
        "head": {"sha": HEAD, "ref": "feature", "repo": repo},
        "base": {"sha": "b" * 40, "ref": "main", "repo": repo},
    }
    prefix = f"/repos/{REPO}"
    replies = {
        prefix + "/pulls/42": pull,
        prefix + "/issues/comments/93": comment,
        prefix + "/collaborators/fixture-member/permission": {
            "permission": "write",
            "user": actor,
        },
    }
    reads = []

    class Fixture(BaseHTTPRequestHandler):
        def do_GET(self):
            reads.append(self.path)
            if (
                self.path not in replies
                or self.headers.get("Authorization") != f"Bearer {SENTINEL}"
            ):
                self.send_error(403)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(replies[self.path]).encode())

        def send_error(self, code, *args):
            reads.append("unexpected-request")
            self.send_response(code)
            self.end_headers()

        def log_message(self, *args):
            pass

    output, summary, event = root / "output", root / "summary", root / "event.json"
    with HTTPServer(("127.0.0.1", 0), Fixture) as server:
        loopback = f"http://127.0.0.1:{server.server_port}"
        env = {
            "PATH": str(root / "bin"),
            "HOME": str(root),
            "PINNED_PYTHON": sys.executable,
            "RUNNER_TEMP": str(root / "runner"),
            "GITHUB_WORKSPACE": str(root),
            "REVIEW_SENSEI_WORKFLOW_REF": "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6",
            "GITHUB_WORKFLOW_REF": f"{REPO}/.github/workflows/review-sensei-review.yml@refs/heads/main",
            "GITHUB_ACTIONS": "true",
            "GITHUB_SHA": revision,
            "GITHUB_REF": "refs/heads/main",
            "REPOSITORY": REPO,
            "GITHUB_REPOSITORY": REPO,
            "REPOSITORY_ID": "101",
            "GITHUB_REPOSITORY_ID": "101",
            "GITHUB_ACTOR": actor["login"],
            "GITHUB_ACTOR_ID": "21",
            "GITHUB_TRIGGERING_ACTOR": actor["login"],
            "GITHUB_OUTPUT": str(output),
            "GITHUB_STEP_SUMMARY": str(summary),
            "GITHUB_EVENT_PATH": str(event),
            "EVENT_KIND": "issue_comment",
            "GITHUB_EVENT_NAME": "issue_comment",
            "HEAD_SHA": "",
            "HEAD_REPOSITORY": "",
            "PULL_REQUEST": "42",
            "GITHUB_API_URL": "https://api.github.com" if reason else loopback,
            "https_proxy": loopback,
            "http_proxy": loopback,
            "no_proxy": "127.0.0.1",
        }
        if reason is None:
            env["GITHUB_TOKEN"] = SENTINEL
        comment["issue_url"] = env["GITHUB_API_URL"] + prefix + "/issues/42"
        event.write_text(
            json.dumps(
                {
                    "action": "created",
                    "repository": repo,
                    "sender": actor,
                    "comment": comment,
                    "issue": {"number": 42, "pull_request": {}, "title": PRIVATE},
                }
            ),
            encoding="utf-8",
        )
        thread = threading.Thread(
            target=server.serve_forever, args=(0.05,), daemon=True
        )
        thread.start()
        try:
            result = subprocess.run(
                ["/bin/bash", "-c", shell],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
        finally:
            server.shutdown()
            thread.join()
    require(result.returncode == 0 and not result.stdout, "planner failed")
    require(
        (root / "runner/bootstrap").read_text().splitlines()
        == ["venv", "offline", "plan"],
        "unexpected provisioning",
    )
    raw = output.read_text(encoding="utf-8")
    summary_text = summary.read_text(encoding="utf-8") if summary.exists() else ""
    require(
        all(
            value not in raw + summary_text + result.stderr
            for value in (body, PRIVATE, actor["login"], SENTINEL, str(root))
        ),
        "private output",
    )
    fields = dict(line.split("=", 1) for line in raw.splitlines())
    require(
        len(fields) == len(raw.splitlines()) and fields.get("policy") == revision,
        "policy mismatch",
    )
    if reason is None:
        expected = ["/pulls/42", "/issues/comments/93", "/pulls/42"]
        if body == "@reviewsensei review":
            expected.append("/collaborators/fixture-member/permission")
        require(
            reads == [prefix + suffix for suffix in expected],
            "unexpected control reads",
        )
        require(
            fields.get("enabled") == "true"
            and fields.get("head_sha") == HEAD
            and "autofix_state" not in fields
            and not summary_text,
            "ordinary routing changed",
        )
        return len(reads)
    require(not reads and "GITHUB_TOKEN" not in env, "unexpected autofix read")
    require(
        fields
        == {
            "policy": revision,
            "enabled": "false",
            "runner_kind": "",
            "credential": "",
            "artifacts": "none",
            "autofix_state": "refused",
            "autofix_reason": reason,
        }
        and "refused" in summary_text,
        "reserved namespace escaped",
    )
    pilot = subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "review_sensei_github",
            "v6-pilot-run",
            "--repository",
            REPO,
            "--repository-id",
            "101",
            "--pull-request",
            "42",
            "--head-sha",
            "",
            "--event",
            "issue_comment",
            "--analyze-fresh-pr",
            "--workflow-event-path",
            str(event),
            "--policy-root",
            str(root / "trusted-policy"),
            "--require-published-verdict",
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    require(
        pilot.returncode == 1
        and not pilot.stdout
        and pilot.stderr == "review-sensei: v6_autofix_reserved\n",
        "pilot dispatch escaped",
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-wheel-sha256", required=True)
    parser.add_argument("--github-wheel-sha256", required=True)
    args = parser.parse_args()
    require(
        sys.flags.isolated and os.name == "posix" and sys.prefix != sys.base_prefix,
        "use clean venv with -I",
    )
    pinned_package("review-sensei", args.core_wheel_sha256)
    github = pinned_package("review-sensei-github", args.github_wheel_sha256)
    caller = (github / "fixtures/v6-caller.yml").read_bytes()
    require(hashlib.sha256(caller).hexdigest() == CALLER, "caller changed")
    shell = plan_shell()
    cases = {
        "propose": (PROPOSE, "disabled"),
        "apply": ("@reviewsensei autofix apply " + "e" * 64, "disabled"),
        "direct": ("@reviewsensei autofix RS-12ABCD", "disabled"),
        "malformed": (PROPOSE + " --push " + PRIVATE, "invalid_command"),
        "quoted": ("> " + PROPOSE, "invalid_command"),
        "review": ("@reviewsensei review", None),
        "discussion": ("@reviewsensei explain this limit", None),
    }
    observations = {}
    for name, (body, reason) in cases.items():
        with tempfile.TemporaryDirectory() as work:
            try:
                reads = run_case(Path(work).resolve(), shell, caller, body, reason)
            except Unqualified as exc:
                raise Unqualified(f"{name}: {exc}") from None
            observations[name] = {"loopback_reads": reads, "reason": reason}
    print(
        json.dumps(
            {
                "qualification": "synthetic",
                "workflow_sha256": WORKFLOW,
                "caller_sha256": CALLER,
                "core_sha256": args.core_wheel_sha256,
                "github_sha256": args.github_wheel_sha256,
                "provisioning": "stubbed",
                "reserved_tokens_supplied": 0,
                "live_qualified": False,
                "cases": observations,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except Unqualified as exc:
        sys.exit(str(exc))
    except Exception:
        sys.exit("qualification unavailable")
