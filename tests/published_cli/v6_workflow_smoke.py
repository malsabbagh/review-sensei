"""Exercise both installed v6 entry points with a synthetic, disabled PR review."""

import hashlib
import importlib.metadata
import json
import re
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def installed_digest(project, wheel):
    dist = importlib.metadata.distribution(project)
    direct_url = json.loads(dist.read_text("direct_url.json") or "{}")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    if (
        not Path(dist.locate_file(""))
        .resolve()
        .is_relative_to(Path(sys.prefix).resolve())
        or direct_url.get("url") != wheel.resolve().as_uri()
        or direct_url.get("archive_info", {}).get("hashes", {}).get("sha256") != digest
    ):
        raise ValueError(f"{project} must be installed from the selected local wheel")
    return digest


def smoke(work: Path, workflow_sha: str, wheel: Path, github_wheel: Path):
    digests = {
        name: installed_digest(name, path)
        for name, path in (
            ("review-sensei", wheel),
            ("review-sensei-github", github_wheel),
        )
    }
    slug = "fixture/review"
    head = "a" * 40
    repo = {"full_name": slug, "id": 17, "fork": False, "default_branch": "main"}
    pull = {
        "number": 1,
        "state": "open",
        "draft": False,
        "head": {"sha": head, "repo": repo},
        "base": {"repo": repo},
    }
    reads = []

    class PullFixture(BaseHTTPRequestHandler):
        def do_GET(self):
            reads.append(self.path)
            if self.path != f"/repos/{slug}/pulls/1":
                self.send_error(404)
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(pull).encode())

        def log_message(self, *args):
            pass

    event = work / "event.json"
    event.write_text(
        json.dumps({"action": "opened", "repository": repo, "pull_request": pull})
    )
    (work / ".reviewsensei.yml").write_text(
        "schema: 1\ninference:\n  backend: local-ollama\n  model: smoke-model\n"
        "github:\n  automatic_reviews: false\n  writes: false\n"
    )
    output = work / "plan"
    outcome = work / "outcome.json"
    console = Path(sys.executable).with_name("review-sensei-github")
    with HTTPServer(("127.0.0.1", 0), PullFixture) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        # These are the only GitHub inputs either installed process receives.
        env = {
            "HOME": str(work),
            "GITHUB_TOKEN": "synthetic-read-token",
            "GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}",
            "GITHUB_EVENT_NAME": "pull_request",
            "EVENT_KIND": "pull_request",
            "GITHUB_EVENT_PATH": str(event),
            "GITHUB_REF": "refs/pull/1/merge",
            "GITHUB_REPOSITORY": slug,
            "REPOSITORY": slug,
            "GITHUB_REPOSITORY_ID": "17",
            "REPOSITORY_ID": "17",
            "PULL_REQUEST": "1",
            "HEAD_SHA": head,
            "POLICY_ROOT": str(work),
            "GITHUB_OUTPUT": str(output),
        }
        try:
            subprocess.run(
                [sys.executable, "-I", "-m", "review_sensei_github.v6_workflow_event"],
                cwd=work,
                env=env,
                check=True,
                timeout=20,
            )
            plan = dict(line.split("=", 1) for line in output.read_text().splitlines())
            if (
                plan.get("enabled") != "false"
                or plan.get("head_sha") != head
                or not re.fullmatch("[0-9a-f]{64}", plan.get("plan_sha", ""))
            ):
                raise ValueError(
                    "installed v6 planner did not bind the synthetic PR and policy"
                )
            subprocess.run(
                [
                    str(console),
                    "v6-run",
                    "--repository",
                    slug,
                    "--repository-id",
                    "17",
                    "--pull-request",
                    "1",
                    "--head-sha",
                    head,
                    "--event",
                    "pull_request",
                    "--workflow-sha",
                    workflow_sha,
                    "--analyze-fresh-pr",
                    "--workflow-event-path",
                    str(event),
                    "--policy-root",
                    str(work),
                    "--coordinator-url",
                    "https://127.0.0.1:1",
                    "--outcome",
                    str(outcome),
                ],
                cwd=work,
                env={**env, "V6_EXPECTED_PLAN_SHA": plan["plan_sha"]},
                check=True,
                stdout=subprocess.DEVNULL,
                timeout=20,
            )
        finally:
            server.shutdown()
            thread.join()
    result = json.loads(outcome.read_text())
    if (
        result.get("status") != "skipped"
        or result.get("diagnostic") != "v6_policy_automatic_reviews_disabled"
        or result.get("model_calls_started") != 0
        or reads != [f"/repos/{slug}/pulls/1"] * 2
    ):
        raise ValueError("installed v6 runner did not honor the synthetic plan")
    return {
        "planner": "PASS",
        "v6-run": "PASS",
        "source_sha": workflow_sha,
        "installed_wheel_sha256": digests,
        "diagnostic": result["diagnostic"],
        "model_calls_started": 0,
    }


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        sha, core, hosted = sys.argv[1:]
        print(json.dumps(smoke(Path(tmp), sha, Path(core), Path(hosted))))
