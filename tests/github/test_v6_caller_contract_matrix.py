"""Preventive v6 caller, workflow, setup, and Worker contract mismatch matrix."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from review_sensei_github.cli import main as cli
from review_sensei_github.errors import GitHubSetupError
from review_sensei_github.http import GitHubHttp
from review_sensei_github.setup import (
    SetupPlanBuilder,
    _historical_prepared_recovery_v5_workflow,
    _historical_v5_workflow,
    _prepared_recovery_workflow,
    _tagged_workflow,
    inspect_installed_caller_drift,
    migrate_caller_preserving_customizations,
)
from review_sensei_github.v6_credential_matrix import (
    BROKER_APP_READ_ALLOWLIST,
    V6_ENDPOINT_CREDENTIAL_MATRIX,
    WORKFLOW_READ_ONLY_SCOPES,
    CredentialKind,
    GitHubEventKind,
    OperationKind,
    V6CredentialPermissionError,
    authorize_v6_endpoint_credential,
)
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6PlannedBatch,
    filtered_hosted_environ,
)
from review_sensei_github.v6_hosted_routing import ROUTE_INPUTS
from review_sensei_github.v6_pilot_runner import (
    V6PilotRunConfig,
    V6PilotRunner,
    run_v6_pilot_cli,
)
from review_sensei_github.v6_workflow_event import (
    main as run_planner,
)
from review_sensei_github.v6_workflow_event import (
    workflow_reader,
)

from review_sensei.configuration import (
    ConfigurationError,
    import_legacy_setup_configuration,
)
from review_sensei.errors import ReviewInputError
from review_sensei.models import ReviewResult

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import major_tag_surface as surface
    import qualify_published_cli as qualifier
finally:
    sys.path.pop(0)

CALLER_PATH = ".github/workflows/review-sensei-review.yml"
CALLEE_PATH = ".github/workflows/review-sensei-v6.yml"
PACKAGE_FIXTURES = (
    ROOT / "packages/python/review-sensei-github/src/review_sensei_github/fixtures"
)
SKILL_RESOURCES = ROOT / ".agents/skills/migrate-reviewsensei-v6/resources"
WORKER_DIR = ROOT / "deploy/cloudflare"
WORKER_FIXTURES = WORKER_DIR / "fixtures"
LEGACY_FIXTURES = ROOT / "tests/fixtures/setup-legacy"
V5_EXAMPLE = ROOT / "examples/github-actions/review-sensei-review.yml"

EXPECTED_READ_ONLY_PERMISSIONS = {
    "contents": "read",
    "pull-requests": "read",
    "issues": "read",
    "checks": "read",
    "actions": "read",
    "id-token": "write",
}
EXPECTED_PLAN_PERMISSIONS = {
    "contents": "read",
    "pull-requests": "read",
    "issues": "read",
}
EXPECTED_SECRETS = ("OLLAMA_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY")
SUPPORTED_EVENTS = (
    "pull_request",
    "issue_comment",
    "pull_request_review_comment",
    "workflow_dispatch",
)


def _caller_bindings_for_event(
    caller_text: str,
    *,
    event_kind: str,
    slug: str,
    repo_id: int,
    pr_number: int,
    head_sha: str,
    dispatch_head_repo: str = "",
) -> dict[str, str]:
    """Evaluate the canonical caller's `with:` expressions for a GitHub event."""

    is_pr_event = event_kind in {"pull_request", "pull_request_review_comment"}
    values = {
        "${{ github.repository }}": slug,
        "${{ github.repository_id }}": str(repo_id),
        "${{ format('{0}', github.event.pull_request.number || github.event.issue.number || inputs.pull_request_number) }}": str(
            pr_number
        ),
        "${{ github.event.pull_request.head.sha }}": head_sha if is_pr_event else "",
        "${{ github.event.pull_request.head.repo.full_name || inputs.head_repository }}": (
            slug if is_pr_event else dispatch_head_repo
        ),
        "${{ github.event_name }}": event_kind,
    }
    with_inputs = surface.workflow_data(caller_text)["jobs"]["review"]["with"]
    return {name: values[expr] for name, expr in with_inputs.items()}


def _event_payload(
    *,
    event_kind: str,
    slug: str,
    repo_id: int,
    pr_number: int,
    head_sha: str,
    actor: dict[str, object],
    head_repo: dict[str, object] | None = None,
    comment_body: str = "@reviewsensei explain this",
    comment_id: int = 27,
) -> tuple[dict[str, object], dict[str, object], dict[str, object], dict[str, object]]:
    repo = {
        "full_name": slug,
        "id": repo_id,
        "fork": False,
        "default_branch": "main",
    }
    pull = {
        "number": pr_number,
        "state": "open",
        "draft": False,
        "head": {
            "sha": head_sha,
            "ref": "feature",
            "repo": head_repo if head_repo is not None else repo,
        },
        "base": {"repo": repo, "sha": "b" * 40, "ref": "main"},
    }
    comment = {
        "id": comment_id,
        "body": comment_body,
        "user": actor,
        "author_association": "OWNER",
        "issue_url": f"https://github.invalid/repos/{slug}/issues/{pr_number}",
        "pull_request_url": f"https://github.invalid/repos/{slug}/pulls/{pr_number}",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "diff_hunk": "@@ -1 +1 @@\n-old\n+new",
        "path": "app.py",
    }
    if event_kind == "pull_request":
        payload = {
            "action": "opened",
            "repository": repo,
            "pull_request": pull,
            "sender": actor,
        }
    elif event_kind == "issue_comment":
        payload = {
            "action": "created",
            "repository": repo,
            "issue": {"number": pr_number, "pull_request": {}},
            "comment": comment,
            "sender": actor,
        }
    elif event_kind == "pull_request_review_comment":
        payload = {
            "action": "created",
            "repository": repo,
            "pull_request": pull,
            "comment": comment,
            "sender": actor,
        }
    elif event_kind == "workflow_dispatch":
        payload = {
            "repository": repo,
            "sender": actor,
            "inputs": {
                "operation": "review",
                "pull_request_number": str(pr_number),
                "review_remaining": "false",
            },
        }
    else:
        raise ValueError(f"unexpected fixture event: {event_kind}")
    return payload, repo, pull, comment


class _MatrixTestBase(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.sandbox = ExitStack()
        self.addCleanup(self.sandbox.close)
        self.repo = Path(self.sandbox.enter_context(tempfile.TemporaryDirectory()))
        self.sandbox.enter_context(
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("unexpected network"),
            )
        )


class V6CanonicalCallerAndWorkflowMatrixTests(_MatrixTestBase):
    """Canonical v6 caller/workflow identity, events, scopes, auth, and backend matrix."""

    def test_canonical_v6_caller_artifacts_agree_and_reject_contract_drift(self):
        canonical_caller = (ROOT / CALLER_PATH).read_bytes()
        callee_bytes = (ROOT / CALLEE_PATH).read_bytes()
        pkg_contract = json.loads(
            (PACKAGE_FIXTURES / "v6-setup-contract.json").read_bytes()
        )
        skill_contract = json.loads(
            (SKILL_RESOURCES / "v6-setup-contract.json").read_bytes()
        )
        self.assertEqual(pkg_contract, skill_contract)
        self.assertEqual(pkg_contract["workflow_path"], CALLEE_PATH)
        self.assertEqual(
            hashlib.sha256(callee_bytes).hexdigest(),
            pkg_contract["workflow_sha256"],
        )
        expected_caller_sha = pkg_contract["caller_sha256"]
        for path in (
            ROOT / CALLER_PATH,
            PACKAGE_FIXTURES / "v6-caller.yml",
            WORKER_FIXTURES / "v6-new-install-caller.yml",
            SKILL_RESOURCES / "review-sensei-review-v6.yml",
        ):
            with self.subTest(path=str(path.relative_to(ROOT))):
                raw = path.read_bytes()
                self.assertEqual(raw, canonical_caller)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), expected_caller_sha)
        self.assertEqual(
            validate_result := surface.validate_v6_source_surface(ROOT),
            {
                "status": "PASS",
                "data_only": True,
                "caller_references": [
                    "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@v6"
                ],
            },
        )
        self.assertEqual(validate_result["status"], "PASS")

        # Preventive mismatch fixtures on copied caller + callee tree.
        caller_text = canonical_caller.decode("utf-8")
        callee_text = callee_bytes.decode("utf-8")
        mismatch_cases = (
            (
                "caller-v5-tag",
                CALLER_PATH,
                "review-sensei-v6.yml@v6",
                "review-sensei-v6.yml@v5",
            ),
            (
                "caller-main-ref",
                CALLER_PATH,
                "review-sensei-v6.yml@v6",
                "review-sensei-v6.yml@main",
            ),
            (
                "caller-sha-ref",
                CALLER_PATH,
                "review-sensei-v6.yml@v6",
                f"review-sensei-v6.yml@{'a' * 40}",
            ),
            (
                "caller-v5-workflow",
                CALLER_PATH,
                "review-sensei-v6.yml@v6",
                "review-sensei-run.yml@v6",
            ),
            (
                "caller-missing-repo-id",
                CALLER_PATH,
                "      repository_id: ${{ github.repository_id }}\n",
                "",
            ),
            (
                "caller-wrong-head-sha",
                CALLER_PATH,
                "github.event.pull_request.head.sha",
                "github.event.pull_request.base.sha",
            ),
            (
                "caller-wrong-repo",
                CALLER_PATH,
                "      repository: ${{ github.repository }}",
                "      repository: ${{ github.actor }}",
            ),
            (
                "caller-secrets-inherit",
                CALLER_PATH,
                "    secrets:\n      OLLAMA_API_KEY: ${{ secrets.OLLAMA_API_KEY }}\n      OPENROUTER_API_KEY: ${{ secrets.OPENROUTER_API_KEY }}\n      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}",
                "    secrets: inherit",
            ),
            (
                "caller-missing-ollama-secret",
                CALLER_PATH,
                "      OLLAMA_API_KEY: ${{ secrets.OLLAMA_API_KEY }}\n",
                "",
            ),
            (
                "caller-remapped-secret",
                CALLER_PATH,
                "${{ secrets.OLLAMA_API_KEY }}",
                "${{ secrets.OTHER_KEY }}",
            ),
            (
                "callee-persist-creds",
                CALLEE_PATH,
                "          persist-credentials: false",
                "          persist-credentials: true",
            ),
            (
                "callee-plan-ref-sha",
                CALLEE_PATH,
                "          ref: ${{ job.workflow_sha }}",
                "          ref: ${{ github.sha }}",
            ),
            (
                "callee-run-sha-drift",
                CALLEE_PATH,
                "REVIEW_SENSEI_WORKFLOW_SHA: ${{ job.workflow_sha }}",
                "REVIEW_SENSEI_WORKFLOW_SHA: ${{ github.sha }}",
            ),
            ("callee-missing-no-deps", CALLEE_PATH, "            --no-deps \\\n", ""),
        )
        for label, target_rel, old, new in mismatch_cases:
            with self.subTest(mismatch=label):
                sandbox_root = Path(
                    self.sandbox.enter_context(tempfile.TemporaryDirectory())
                )
                (sandbox_root / ".github/workflows").mkdir(parents=True)
                (sandbox_root / CALLER_PATH).write_text(
                    caller_text, encoding="utf-8", newline="\n"
                )
                (sandbox_root / CALLEE_PATH).write_text(
                    callee_text, encoding="utf-8", newline="\n"
                )
                target_file = sandbox_root / target_rel
                original = target_file.read_text(encoding="utf-8")
                self.assertIn(old, original)
                target_file.write_text(
                    original.replace(old, new, 1), encoding="utf-8", newline="\n"
                )
                with self.assertRaises(ValueError):
                    surface.validate_v6_source_surface(sandbox_root)

    def test_all_four_v6_events_bind_and_reject_event_and_identity_mismatches(self):
        caller_text = (ROOT / CALLER_PATH).read_text(encoding="utf-8")
        callee_text = (ROOT / CALLEE_PATH).read_text(encoding="utf-8")
        callee = surface.workflow_data(callee_text)
        plan_step = next(
            step
            for step in callee["jobs"]["plan"]["steps"]
            if step.get("id") == "entry"
        )
        slug, repo_id, pr_number, head_sha = "acme/widgets", 17, 42, "a" * 40
        actor = {"id": 81, "login": "maintainer", "type": "User"}
        policy_root = self.repo / "policy"
        policy_root.mkdir()
        (policy_root / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: cloud-ollama\n  model: qwen3.5:397b-cloud\ngithub:\n  writes: false\n",
            encoding="utf-8",
            newline="\n",
        )

        for event_kind in SUPPORTED_EVENTS:
            with self.subTest(event_kind=event_kind):
                payload, _repo, pull, comment = _event_payload(
                    event_kind=event_kind,
                    slug=slug,
                    repo_id=repo_id,
                    pr_number=pr_number,
                    head_sha=head_sha,
                    actor=actor,
                )
                event_file = self.repo / f"{event_kind}.json"
                event_file.write_text(
                    json.dumps(payload), encoding="utf-8", newline="\n"
                )
                output_file = self.repo / f"{event_kind}.outputs"
                bindings = _caller_bindings_for_event(
                    caller_text,
                    event_kind=event_kind,
                    slug=slug,
                    repo_id=repo_id,
                    pr_number=pr_number,
                    head_sha=head_sha,
                )
                context = {f"${{{{ inputs.{k} }}}}": v for k, v in bindings.items()}
                env = {
                    name: context[expr]
                    for name, expr in plan_step["env"].items()
                    if expr.startswith("${{ inputs.")
                }
                env.update(
                    {
                        "GITHUB_EVENT_NAME": event_kind,
                        "GITHUB_REF": (
                            f"refs/pull/{pr_number}/merge"
                            if event_kind
                            in {"pull_request", "pull_request_review_comment"}
                            else "refs/heads/main"
                        ),
                        "GITHUB_ACTOR": "maintainer",
                        "GITHUB_ACTOR_ID": "81",
                        "GITHUB_TRIGGERING_ACTOR": "maintainer",
                        "GITHUB_TOKEN": "fixture-token",
                        "GITHUB_API_URL": "https://github.invalid",
                        "GITHUB_REPOSITORY": slug,
                        "GITHUB_REPOSITORY_ID": str(repo_id),
                        "GITHUB_EVENT_PATH": str(event_file),
                        "GITHUB_OUTPUT": str(output_file),
                        "POLICY_ROOT": str(policy_root),
                    }
                )
                responses = {
                    f"/repos/{slug}/pulls/{pr_number}": pull,
                    f"/repos/{slug}/collaborators/maintainer/permission": {
                        "permission": "write",
                        "user": actor,
                    },
                    f"/repos/{slug}/issues/comments/{comment['id']}": comment,
                    f"/repos/{slug}/pulls/comments/{comment['id']}": comment,
                }

                def fake_get(method, path, *, token, _responses=responses):
                    self.assertEqual((method, token), ("GET", "fixture-token"))
                    return 200, _responses[path]

                with (
                    patch.dict(os.environ, env, clear=True),
                    patch.object(GitHubHttp, "request", side_effect=fake_get),
                ):
                    run_planner()
                outputs = dict(
                    line.split("=", 1)
                    for line in output_file.read_text(encoding="utf-8").splitlines()
                )
                self.assertEqual(outputs["head_sha"], head_sha)
                self.assertEqual(outputs["runner_kind"], "hosted")
                self.assertEqual(outputs["credential"], "OLLAMA_API_KEY")
                self.assertEqual(outputs["enabled"], "true")

                # Preventive mismatch cases per event boundary.
                mismatch_env_cases = [
                    ("bad-event", {"EVENT_KIND": "pull_request_target"}, ValueError),
                    (
                        "event-context-mismatch",
                        {"GITHUB_EVENT_NAME": "push"},
                        ReviewInputError,
                    ),
                    (
                        "repo-context-mismatch",
                        {"GITHUB_REPOSITORY": "evil/repo"},
                        ReviewInputError,
                    ),
                    (
                        "repo-id-mismatch",
                        {"GITHUB_REPOSITORY_ID": "999"},
                        ReviewInputError,
                    ),
                    (
                        "wrong-ref",
                        {
                            "GITHUB_REF": (
                                "refs/heads/main"
                                if event_kind
                                in {"pull_request", "pull_request_review_comment"}
                                else f"refs/pull/{pr_number}/merge"
                            )
                        },
                        ReviewInputError,
                    ),
                ]
                for mismatch_name, overrides, exc_type in mismatch_env_cases:
                    with (
                        self.subTest(event_kind=event_kind, mismatch=mismatch_name),
                        patch.dict(os.environ, {**env, **overrides}, clear=True),
                        patch.object(GitHubHttp, "request", side_effect=fake_get),
                        self.assertRaises(exc_type),
                    ):
                        run_planner()

        # Fork head repository rejected even on workflow_dispatch/pull_request.
        fork_payload, _r, _p, _c = _event_payload(
            event_kind="workflow_dispatch",
            slug=slug,
            repo_id=repo_id,
            pr_number=pr_number,
            head_sha=head_sha,
            actor=actor,
        )
        fork_payload["inputs"]["head_repository"] = "forker/widgets"
        fork_file = self.repo / "fork_dispatch.json"
        fork_file.write_text(json.dumps(fork_payload), encoding="utf-8", newline="\n")
        fork_env = {
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_ACTOR": "maintainer",
            "GITHUB_ACTOR_ID": "81",
            "GITHUB_TRIGGERING_ACTOR": "maintainer",
            "GITHUB_TOKEN": "fixture-token",
            "GITHUB_API_URL": "https://github.invalid",
            "GITHUB_REPOSITORY": slug,
            "GITHUB_REPOSITORY_ID": str(repo_id),
            "GITHUB_EVENT_PATH": str(fork_file),
            "GITHUB_OUTPUT": str(self.repo / "fork.out"),
            "POLICY_ROOT": str(policy_root),
            "REPOSITORY": slug,
            "REPOSITORY_ID": str(repo_id),
            "PULL_REQUEST": str(pr_number),
            "HEAD_SHA": "",
            "HEAD_REPOSITORY": "forker/widgets",
            "EVENT_KIND": "workflow_dispatch",
        }

        def fork_dispatch_get(method, path, *, token, _pull=_p):
            if path.endswith("/collaborators/maintainer/permission"):
                return 200, {"permission": "write", "user": actor}
            if path.endswith(f"/pulls/{pr_number}"):
                return 200, _pull
            raise AssertionError(f"unexpected path: {method} {path}")

        with (
            patch.dict(os.environ, fork_env, clear=True),
            patch.object(
                GitHubHttp,
                "request",
                side_effect=fork_dispatch_get,
            ),
            self.assertRaises(ReviewInputError) as exc,
        ):
            run_planner()
        self.assertEqual(exc.exception.diagnostic, "v6_dispatch_binding_invalid")

        real_fork_pull = {
            **_p,
            "head": {
                **_p["head"],
                "repo": {"id": 99, "full_name": "forker/widgets", "fork": True},
            },
        }

        def real_fork_get(method, path, *, token, _pull=real_fork_pull):
            if path.endswith("/collaborators/maintainer/permission"):
                return 200, {"permission": "write", "user": actor}
            if path.endswith(f"/pulls/{pr_number}"):
                return 200, _pull
            raise AssertionError(f"unexpected path: {method} {path}")

        with (
            patch.dict(os.environ, fork_env, clear=True),
            patch.object(GitHubHttp, "request", side_effect=real_fork_get),
        ):
            run_planner()
        fork_outputs = dict(
            line.split("=", 1)
            for line in (self.repo / "fork.out")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        self.assertEqual(fork_outputs["enabled"], "true")
        self.assertEqual(fork_outputs["head_sha"], head_sha)

        fork_payload["inputs"]["head_repository"] = "other/widgets"
        fork_file.write_text(json.dumps(fork_payload), encoding="utf-8", newline="\n")
        with (
            patch.dict(
                os.environ, {**fork_env, "HEAD_REPOSITORY": "other/widgets"}, clear=True
            ),
            patch.object(GitHubHttp, "request", side_effect=real_fork_get),
            self.assertRaises(ReviewInputError) as bad_fork_exc,
        ):
            run_planner()
        self.assertEqual(
            bad_fork_exc.exception.diagnostic, "v6_dispatch_binding_invalid"
        )

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash")
    def test_v6_workflow_bash_identity_and_fork_gates_reject_malformed_inputs(self):
        callee = surface.workflow_data((ROOT / CALLEE_PATH).read_text(encoding="utf-8"))
        validate_step = next(
            step
            for step in callee["jobs"]["v6"]["steps"]
            if step.get("name")
            == "Validate trusted v6 inputs and reject fork head execution"
        )
        valid_env = {
            "REPOSITORY": "acme/widgets",
            "REPOSITORY_ID": "17",
            "PULL_REQUEST": "42",
            "HEAD_SHA": "a" * 40,
            "HEAD_REPOSITORY": "acme/widgets",
            "OPERATION_ID": "v6:17:42:aaaaaaaaaaaa:pr_review_publish",
            "EVENT_KIND": "pull_request",
            "EFFECT_KIND": "pr_review_publish",
        }
        bash = shutil.which("bash")
        assert bash is not None
        ok = subprocess.run(
            [bash, "-c", validate_step["run"]],
            env=valid_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)

        gate_mismatches = (
            ("bad-repo-slug", {"REPOSITORY": "acme"}, "repository input is invalid"),
            (
                "fork-head-repo",
                {"HEAD_REPOSITORY": "forker/widgets"},
                "refuses fork/untrusted head repository",
            ),
            (
                "fork-head-repo-inline",
                {
                    "EVENT_KIND": "pull_request_review_comment",
                    "HEAD_REPOSITORY": "forker/widgets",
                },
                "refuses fork/untrusted head repository",
            ),
            (
                "malformed-fork-head-repo-dispatch",
                {
                    "EVENT_KIND": "workflow_dispatch",
                    "HEAD_REPOSITORY": "bad repo slug!",
                },
                "head_repository input is invalid",
            ),
            (
                "zero-repo-id",
                {"REPOSITORY_ID": "0"},
                "repository_id must be a positive decimal integer",
            ),
            (
                "non-numeric-pr",
                {"PULL_REQUEST": "abc"},
                "pull_request_number must be a positive decimal integer",
            ),
            ("short-head-sha", {"HEAD_SHA": "abcd"}, "head_sha must be a 40-hex SHA-1"),
            ("unsupported-event", {"EVENT_KIND": "push"}, "unsupported v6 event input"),
            (
                "bad-operation-id",
                {"OPERATION_ID": "bad op id!"},
                "operation_id contains unsupported characters",
            ),
            (
                "bad-effect-kind",
                {"EFFECT_KIND": "Bad-Effect"},
                "effect_kind is invalid",
            ),
        )
        for label, overrides, expected_err in gate_mismatches:
            with self.subTest(gate=label):
                res = subprocess.run(
                    [bash, "-c", validate_step["run"]],
                    env={**valid_env, **overrides},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(expected_err, res.stderr)

        for event_kind in ("workflow_dispatch", "issue_comment"):
            with self.subTest(maintainer_fork_event=event_kind):
                ok_fork = subprocess.run(
                    [bash, "-c", validate_step["run"]],
                    env={
                        **valid_env,
                        "EVENT_KIND": event_kind,
                        "HEAD_REPOSITORY": "forker/widgets",
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(ok_fork.returncode, 0, ok_fork.stderr)

    def test_runner_read_scopes_and_app_write_auth_contract_reject_widening(self):
        caller = surface.workflow_data((ROOT / CALLER_PATH).read_text(encoding="utf-8"))
        callee = surface.workflow_data((ROOT / CALLEE_PATH).read_text(encoding="utf-8"))
        self.assertEqual(caller["permissions"], EXPECTED_READ_ONLY_PERMISSIONS)
        self.assertEqual(callee["permissions"], EXPECTED_READ_ONLY_PERMISSIONS)
        self.assertEqual(
            callee["jobs"]["v6"]["permissions"], EXPECTED_READ_ONLY_PERMISSIONS
        )
        self.assertEqual(
            callee["jobs"]["plan"]["permissions"], EXPECTED_PLAN_PERMISSIONS
        )
        self.assertNotIn("id-token", callee["jobs"]["plan"]["permissions"])

        # Widening any repository permission in callee fails surface check.
        callee_raw = (ROOT / CALLEE_PATH).read_text(encoding="utf-8")
        for widened in (
            ("contents: read", "contents: write"),
            ("pull-requests: read", "pull-requests: write"),
            ("issues: read", "issues: write"),
            ("checks: read", "checks: write"),
            ("actions: read", "actions: write"),
        ):
            with self.subTest(widened=widened[1]):
                sandbox_root = Path(
                    self.sandbox.enter_context(tempfile.TemporaryDirectory())
                )
                (sandbox_root / ".github/workflows").mkdir(parents=True)
                (sandbox_root / CALLEE_PATH).write_text(
                    callee_raw.replace(widened[0], widened[1]),
                    encoding="utf-8",
                    newline="\n",
                )
                with self.assertRaisesRegex(ValueError, "write permissions"):
                    surface._validate_v6_surface(
                        sandbox_root, caller, workflow_source=True
                    )

        # Credential matrix least-privilege enforcement:
        # 1. Bulk reads use workflow_github_token only and forbid app_broker.
        # 2. Broker authority reads (exact 5-item allowlist) & mutations use app_broker only.
        broker_reads = {
            eid
            for eid, rule in V6_ENDPOINT_CREDENTIAL_MATRIX.items()
            if rule.operation_kind == OperationKind.BROKER_AUTHORITY_READ
        }
        self.assertEqual(broker_reads, set(BROKER_APP_READ_ALLOWLIST))
        for endpoint_id, rule in V6_ENDPOINT_CREDENTIAL_MATRIX.items():
            event = next(iter(rule.supported_events))
            visibility = next(iter(rule.supported_visibilities))
            if rule.operation_kind == OperationKind.BULK_READ:
                self.assertTrue(
                    set(rule.required_permissions) <= WORKFLOW_READ_ONLY_SCOPES
                )
                authorize_v6_endpoint_credential(
                    endpoint_id,
                    CredentialKind.WORKFLOW_GITHUB_TOKEN,
                    event=event,
                    visibility=visibility,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                )
                with self.assertRaises(ReviewInputError) as app_err:
                    authorize_v6_endpoint_credential(
                        endpoint_id,
                        CredentialKind.APP_BROKER,
                        event=event,
                        visibility=visibility,
                        granted_scopes=(),
                    )
                self.assertEqual(
                    app_err.exception.diagnostic, "v6_app_fallback_forbidden"
                )
                missing = rule.required_permissions[0]
                reduced_scopes = WORKFLOW_READ_ONLY_SCOPES - {missing}
                with self.assertRaises(V6CredentialPermissionError):
                    authorize_v6_endpoint_credential(
                        endpoint_id,
                        CredentialKind.WORKFLOW_GITHUB_TOKEN,
                        event=event,
                        visibility=visibility,
                        granted_scopes=reduced_scopes,
                    )
            else:
                with self.assertRaises(ReviewInputError) as wf_err:
                    authorize_v6_endpoint_credential(
                        endpoint_id,
                        CredentialKind.WORKFLOW_GITHUB_TOKEN,
                        event=event,
                        visibility=visibility,
                        granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    )
                self.assertEqual(
                    wf_err.exception.diagnostic, "v6_workflow_token_forbidden"
                )

        # workflow_reader only permits GET requests inside the target repo prefix.
        reader = workflow_reader("https://api.github.com", "acme/widgets")
        for method, path in (
            ("POST", "/repos/acme/widgets/issues/1/comments"),
            ("GET", "/repos/other/repo/pulls/1"),
        ):
            with (
                self.subTest(method=method, path=path),
                self.assertRaises(ReviewInputError) as err,
            ):
                reader.request(method, path, token="fixture")
            self.assertEqual(err.exception.diagnostic, "v6_untrusted_context_request")

    def test_credential_backend_overrides_hosted_runner_and_name_only_ollama_secret(
        self,
    ):
        callee_text = (ROOT / CALLEE_PATH).read_text(encoding="utf-8")
        callee = surface.workflow_data(callee_text)
        plan_entry_env = next(
            step
            for step in callee["jobs"]["plan"]["steps"]
            if step.get("id") == "entry"
        )["env"]
        v6_run_env = next(
            step
            for step in callee["jobs"]["v6"]["steps"]
            if step.get("name") == "Run ReviewSensei v6 review"
        )["env"]

        # Both jobs must enumerate the same closed set of non-secret fields.
        expected_inputs = {
            f"{prefix}_{field}"
            for prefix in (
                "SENSEI",
                "SENSEI_REVIEW",
                "SENSEI_REVIEW_PRIMARY",
                "SENSEI_REVIEW_REPLY",
                "SENSEI_REVIEW_REASSESSMENT",
                "SENSEI_REVIEW_PRIOR_VERIFICATION",
                "SENSEI_REVIEW_EVIDENCE_VERIFICATION",
                "SENSEI_REVIEW_DECISION",
                "SENSEI_REVIEW_FINDING_EQUIVALENCE",
                "SENSEI_REVIEW_DECISION_SHADOW",
            )
            for field in (
                "PROVIDER",
                "MODEL",
                "REASONING",
                "MAX_OUTPUT_TOKENS",
                "TIMEOUT_SECONDS",
                "MAX_CALLS",
                "MAX_RETRIES",
                "CONTEXT_OUTPUT_RESERVE_TOKENS",
            )
        } | {"SENSEI_STAGE_ROUTES", "REVIEWSENSEI_PROVIDER", "REVIEWSENSEI_MODEL"}
        self.assertEqual(ROUTE_INPUTS, expected_inputs)
        self.assertNotIn("tojson(vars)", callee_text.lower())
        self.assertIn('export V6_EXPECTED_POLICY_COMMIT="$policy"', callee_text)
        for env_map in (plan_entry_env, v6_run_env):
            vars_refs = {
                k: v for k, v in env_map.items() if isinstance(v, str) and "vars." in v
            }
            self.assertEqual(
                vars_refs,
                {key: "${{ vars." + key + " }}" for key in expected_inputs},
            )
        # Plan job never receives secrets; v6 job binds each secret conditionally by name only.
        self.assertFalse(any("secrets." in str(v) for v in plan_entry_env.values()))
        for secret_name in (*EXPECTED_SECRETS, "OPENAI_COMPATIBLE_API_KEY"):
            self.assertEqual(
                v6_run_env[secret_name],
                f"${{{{ needs.plan.outputs.credential == '{secret_name}' && secrets.{secret_name} || '' }}}}",
            )

        # hosted_runner default/override/local-bypass contract in review-sensei-v6.yml.
        self.assertEqual(
            callee["on"]["workflow_call"]["inputs"]["hosted_runner"]["default"],
            "ubuntu-latest",
        )
        self.assertEqual(
            callee["jobs"]["plan"]["runs-on"],
            "${{ inputs.hosted_runner || 'ubuntu-latest' }}",
        )
        self.assertIn(
            '["self-hosted","linux","x64","ollama"]',
            callee["jobs"]["v6"]["runs-on"],
        )
        self.assertIn(
            "needs.plan.outputs.hosted_runner",
            callee["jobs"]["v6"]["runs-on"],
        )
        if os.name == "posix" and (bash := shutil.which("bash")):
            hr_step = next(
                step
                for step in callee["jobs"]["plan"]["steps"]
                if step.get("id") == "hosted-runner"
            )
            for supplied, expected_label in (
                ("", "ubuntu-latest"),
                ("ubuntu-latest", "ubuntu-latest"),
                ("company-linux-x64", "company-linux-x64"),
                ("bad runner", None),
                ('["self-hosted","linux"]', None),
            ):
                with self.subTest(hosted_runner=supplied):
                    hr_out = self.repo / "hr_out"
                    hr_out.unlink(missing_ok=True)
                    res = subprocess.run(
                        [bash, "-c", hr_step["run"]],
                        env={"GITHUB_OUTPUT": str(hr_out), "HOSTED_RUNNER": supplied},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if expected_label is None:
                        self.assertNotEqual(res.returncode, 0)
                        self.assertFalse(hr_out.exists())
                    else:
                        self.assertEqual(res.returncode, 0, res.stderr)
                        self.assertEqual(
                            hr_out.read_text(encoding="utf-8"),
                            f"label={expected_label}\n",
                        )

        # Only declared inputs and credential names survive this filter.
        filtered = filtered_hosted_environ(
            {
                "REVIEWSENSEI_PROVIDER": "cloud-ollama",
                "REVIEWSENSEI_MODEL": "qwen3.5:397b-cloud",
                "OLLAMA_API_KEY": "secret-ollama",
                "OPENROUTER_API_KEY": "secret-openrouter",
                "OPENAI_API_KEY": "secret-openai",
                "OPENAI_COMPATIBLE_API_KEY": "synthetic-gateway",
                "REVIEWSENSEI_PROVIDER_MODE": "cloud",
                "REVIEWSENSEI_LOCAL_MODEL": "stale-local",
                "REVIEWSENSEI_CLOUD_MODEL": "stale-cloud",
                "AWS_SECRET_ACCESS_KEY": "unrelated",
            }
        )
        self.assertEqual(
            set(filtered),
            {
                "REVIEWSENSEI_PROVIDER",
                "REVIEWSENSEI_MODEL",
                "OLLAMA_API_KEY",
                "OPENROUTER_API_KEY",
                "OPENAI_API_KEY",
                "OPENAI_COMPATIBLE_API_KEY",
            },
        )

        # Backend/runner_kind/credential resolution matrix in plan_workflow().
        slug, repo_id, pr_number, head_sha = "acme/widgets", 17, 42, "a" * 40
        actor = {"id": 81, "login": "maintainer", "type": "User"}
        payload, _r, pull, _c = _event_payload(
            event_kind="pull_request",
            slug=slug,
            repo_id=repo_id,
            pr_number=pr_number,
            head_sha=head_sha,
            actor=actor,
        )
        event_file = self.repo / "pr.json"
        event_file.write_text(json.dumps(payload), encoding="utf-8", newline="\n")
        policy_root = self.repo / "policy"
        policy_root.mkdir()
        base_env = {
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REF": f"refs/pull/{pr_number}/merge",
            "GITHUB_TOKEN": "fixture",
            "GITHUB_API_URL": "https://github.invalid",
            "GITHUB_REPOSITORY": slug,
            "GITHUB_REPOSITORY_ID": str(repo_id),
            "GITHUB_EVENT_PATH": str(event_file),
            "POLICY_ROOT": str(policy_root),
            "REPOSITORY": slug,
            "REPOSITORY_ID": str(repo_id),
            "PULL_REQUEST": str(pr_number),
            "HEAD_SHA": head_sha,
            "EVENT_KIND": "pull_request",
        }
        backend_cases = (
            (
                "declared-local",
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\n",
                {},
                "local",
                "",
            ),
            (
                "cloud-ollama-override",
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\n",
                {
                    "REVIEWSENSEI_PROVIDER": "cloud-ollama",
                    "REVIEWSENSEI_MODEL": "qwen3.5:397b-cloud",
                },
                "hosted",
                "OLLAMA_API_KEY",
            ),
            (
                "openrouter",
                "schema: 1\ninference:\n  backend: openrouter\n  model: anthropic/claude-sonnet-4\n",
                {},
                "hosted",
                "OPENROUTER_API_KEY",
            ),
            (
                "openai-compatible",
                "schema: 1\ninference:\n  backend: openai-compatible\n  model: gpt-4.1\nadvanced:\n  endpoint:\n    base_url: https://gateway.example.invalid/v1\n    allow_custom_endpoint: true\n    credential_env: OPENAI_COMPATIBLE_API_KEY\n",
                {},
                "hosted",
                "OPENAI_COMPATIBLE_API_KEY",
            ),
            (
                "openai",
                "schema: 1\ninference:\n  backend: openai\n  model: gpt-4.1\n",
                {},
                "hosted",
                "OPENAI_API_KEY",
            ),
        )
        for label, cfg_text, extra_env, expected_runner, expected_cred in backend_cases:
            with self.subTest(backend=label):
                out_file = self.repo / f"{label}.out"
                (policy_root / ".reviewsensei.yml").write_text(
                    cfg_text, encoding="utf-8", newline="\n"
                )
                with (
                    patch.dict(
                        os.environ,
                        {**base_env, **extra_env, "GITHUB_OUTPUT": str(out_file)},
                        clear=True,
                    ),
                    patch.object(GitHubHttp, "request", return_value=(200, pull)),
                ):
                    run_planner()
                parsed = dict(
                    line.split("=", 1)
                    for line in out_file.read_text(encoding="utf-8").splitlines()
                )
                self.assertEqual(parsed["runner_kind"], expected_runner)
                self.assertEqual(parsed["credential"], expected_cred)

        # Disallowed backends and undeclared credentials fail closed.
        for bad_label, cfg_text, exc_type, diag in (
            (
                "gemini-disallowed",
                "schema: 1\ninference:\n  backend: gemini\n  model: gemini-2.5-pro\n",
                ConfigurationError,
                None,
            ),
            (
                "fixture-disallowed",
                "schema: 1\ninference:\n  backend: fixture\n  model: fixture\n",
                ConfigurationError,
                None,
            ),
            (
                "undeclared-secret",
                "schema: 1\ninference:\n  backend: openai-compatible\n  model: gpt-4.1\nadvanced:\n  endpoint:\n    base_url: https://gateway.example.invalid/v1\n    allow_custom_endpoint: true\n    credential_env: ANTHROPIC_API_KEY\n",
                ReviewInputError,
                "v6_undeclared_provider_credential",
            ),
        ):
            with self.subTest(bad_backend=bad_label):
                out_file = self.repo / f"{bad_label}.out"
                (policy_root / ".reviewsensei.yml").write_text(
                    cfg_text, encoding="utf-8", newline="\n"
                )
                with (
                    patch.dict(
                        os.environ,
                        {**base_env, "GITHUB_OUTPUT": str(out_file)},
                        clear=True,
                    ),
                    patch.object(GitHubHttp, "request", return_value=(200, pull)),
                    self.assertRaises(exc_type) as err,
                ):
                    run_planner()
                if diag is not None:
                    self.assertEqual(err.exception.diagnostic, diag)
                self.assertFalse(out_file.exists())

        # Plan drift between plan and v6 jobs fails closed via V6_EXPECTED_PLAN_SHA.
        (policy_root / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: cloud-ollama\n  model: qwen3.5:397b-cloud\n",
            encoding="utf-8",
            newline="\n",
        )
        plan_out = self.repo / "drift.out"
        with (
            patch.dict(
                os.environ,
                {**base_env, "GITHUB_OUTPUT": str(plan_out)},
                clear=True,
            ),
            patch.object(GitHubHttp, "request", return_value=(200, pull)),
        ):
            run_planner()
        plan_sha = dict(
            line.split("=", 1)
            for line in plan_out.read_text(encoding="utf-8").splitlines()
        )["plan_sha"]
        with (
            patch.dict(
                os.environ,
                {
                    **base_env,
                    "V6_EXPECTED_PLAN_SHA": plan_sha,
                    "REVIEWSENSEI_PROVIDER": "openrouter",
                    "REVIEWSENSEI_MODEL": "anthropic/claude-sonnet-4",
                },
                clear=True,
            ),
            patch(
                "review_sensei_github.v6_workflow_event.workflow_reader",
                return_value=Mock(
                    request=Mock(return_value=(200, pull)),
                    repository_path=lambda r, p: f"/repos/{r}{p}",
                ),
            ),
            self.assertRaises(ReviewInputError) as drift_err,
        ):
            run_v6_pilot_cli(
                [
                    "--repository",
                    slug,
                    "--repository-id",
                    str(repo_id),
                    "--pull-request",
                    str(pr_number),
                    "--workflow-sha",
                    "c" * 40,
                    "--event",
                    "pull_request",
                    "--head-sha",
                    head_sha,
                    "--analyze-fresh-pr",
                    "--workflow-event-path",
                    str(event_file),
                    "--policy-root",
                    str(policy_root),
                ]
            )
        self.assertEqual(drift_err.exception.diagnostic, "v6_workflow_plan_changed")


class V6WorkerCompatibilityAndManagedUpgradeTests(_MatrixTestBase):
    """Worker compatibility and idempotent managed upgrades (`setup-v6` / `v5 -> v6`)."""

    def test_worker_and_python_v6_contracts_and_fixtures_stay_aligned(self):
        wrangler = json.loads(
            (WORKER_DIR / "wrangler.jsonc").read_text(encoding="utf-8")
        )
        self.assertEqual(wrangler["vars"]["PUBLIC_WORKFLOW_TAG"], "v5")
        self.assertEqual(wrangler["vars"]["V6_WORKFLOW_TAG"], "v6")

        onboarding_ts = (WORKER_DIR / "src/v6-onboarding.ts").read_text(
            encoding="utf-8"
        )
        self.assertIn('export const V6_ONBOARDING_TAG = "v6";', onboarding_ts)
        self.assertIn(
            f'export const V6_ONBOARDING_WORKFLOW = "{CALLEE_PATH}";', onboarding_ts
        )
        for event_kind in SUPPORTED_EVENTS:
            self.assertIn(f'"{event_kind}"', onboarding_ts)

        coordinator_ts = (WORKER_DIR / "src/v6-pr-coordinator.ts").read_text(
            encoding="utf-8"
        )
        allowed_match = re.search(
            r"const ALLOWED_EVENTS = new Set\(\[(.*?)\]\);",
            coordinator_ts,
            flags=re.S,
        )
        self.assertIsNotNone(allowed_match)
        ts_events = set(re.findall(r'"([^"]+)"', allowed_match.group(1)))
        self.assertEqual(ts_events, {e.value for e in GitHubEventKind})

        github_app_ts = (WORKER_DIR / "src/github-app.ts").read_text(encoding="utf-8")
        self.assertIn("review-sensei/setup-v6-", github_app_ts)
        self.assertNotIn("V6_STABLE_ENABLED", wrangler["vars"])
        self.assertIs(wrangler["keep_vars"], True)
        self.assertIn("buildV6SetupFiles(V6_STABLE_TAG)", github_app_ts)
        for module in (
            "github-app",
            "token-broker",
            "v6-pr-coordinator",
            "v6-onboarding",
        ):
            source = (WORKER_DIR / f"src/{module}.ts").read_text(encoding="utf-8")
            for resolver in (
                "publicWorkflowRuntimeShas(",
                "publicWorkflowSha(",
                "workflowRuntimeShas(",
            ):
                self.assertNotIn(resolver, source, module)
        self.assertEqual(
            (WORKER_FIXTURES / "v6-new-install-caller.yml").read_bytes(),
            (PACKAGE_FIXTURES / "v6-caller.yml").read_bytes(),
        )

    def test_bundled_caller_matches_independent_stable_release(self):
        # Signed v6-stable v0.9.11, commit 59cf44a6f81f4acc7562854a38fc4ac82219684d.
        # Use the caller_sha256 from that release's v6-setup-contract.json,
        # independent of the rolling caller and contract in this checkout.
        caller = (WORKER_FIXTURES / "v6-new-install-caller.yml").read_bytes()
        self.assertEqual(
            hashlib.sha256(caller).hexdigest(),
            "5a998a6413429999db474ef2c390a26ffbe6dc888d8ab93a20a8c081c3cda499",
        )

    def test_idempotent_managed_upgrades_across_predecessors_and_receipt_callers(self):
        contract = json.loads(
            (PACKAGE_FIXTURES / "v6-setup-contract.json").read_bytes()
        )
        expected_caller = (ROOT / CALLER_PATH).read_bytes()
        predecessors: list[tuple[str, bytes]] = []
        for name, digest in contract["managed_predecessors"].items():
            raw = (
                V5_EXAMPLE if name == V5_EXAMPLE.name else WORKER_FIXTURES / name
            ).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            predecessors.append((name, raw))
        # Also cover additional exact managed v5/v3/v2 predecessors recognized by setup.py.
        for label, raw in (
            ("tagged-v5", _tagged_workflow("v5").encode("utf-8")),
            ("prepared-recovery-v5", _prepared_recovery_workflow("v5").encode("utf-8")),
            (
                "historical-prepared-recovery-v5",
                _historical_prepared_recovery_v5_workflow("v5").encode("utf-8"),
            ),
            ("historical-v5", _historical_v5_workflow("v5").encode("utf-8")),
            (
                "v2-python",
                (LEGACY_FIXTURES / "v2-python-review.yml")
                .read_text(encoding="utf-8")
                .encode("utf-8"),
            ),
            (
                "v2-worker",
                (LEGACY_FIXTURES / "v2-worker-review.yml")
                .read_text(encoding="utf-8")
                .encode("utf-8"),
            ),
            (
                "pre-marker-python",
                (LEGACY_FIXTURES / "pre-marker-python-review.yml")
                .read_text(encoding="utf-8")
                .encode("utf-8"),
            ),
            (
                "pre-marker-worker",
                (LEGACY_FIXTURES / "pre-marker-worker-review.yml")
                .read_text(encoding="utf-8")
                .encode("utf-8"),
            ),
            (
                "intermediate-pre-marker-worker",
                (LEGACY_FIXTURES / "intermediate-pre-marker-worker-review.yml")
                .read_text(encoding="utf-8")
                .encode("utf-8"),
            ),
        ):
            predecessors.append((label, raw))

        for label, old_bytes in predecessors:
            with self.subTest(predecessor=label):
                work = Path(self.sandbox.enter_context(tempfile.TemporaryDirectory()))
                caller = work / CALLER_PATH
                caller.parent.mkdir(parents=True)
                caller.write_bytes(old_bytes)

                first_out = io.StringIO()
                first_err = io.StringIO()
                with redirect_stdout(first_out), redirect_stderr(first_err):
                    rc = cli(
                        [
                            "setup",
                            "--context-root",
                            str(work),
                            "--public-workflow-tag",
                            "v6",
                            "--migrate",
                            "--write",
                            "--json",
                        ]
                    )
                self.assertEqual(
                    rc,
                    0,
                    f"stdout={first_out.getvalue()!r} stderr={first_err.getvalue()!r}",
                )
                first_json = json.loads(first_out.getvalue())
                self.assertTrue(first_json["written"])
                self.assertEqual(caller.read_bytes(), expected_caller)
                self.assertEqual(
                    hashlib.sha256(caller.read_bytes()).hexdigest(),
                    contract["caller_sha256"],
                )

                # Idempotent repeat with both v6 and default (v5) tags makes zero writes.
                with (
                    patch.object(
                        Path,
                        "write_bytes",
                        side_effect=AssertionError("unexpected rewrite"),
                    ),
                    patch.object(
                        Path,
                        "write_text",
                        side_effect=AssertionError("unexpected rewrite"),
                    ),
                ):
                    for tag_args in (["--public-workflow-tag", "v6"], []):
                        second_out = io.StringIO()
                        with redirect_stdout(second_out):
                            rc2 = cli(
                                [
                                    "setup",
                                    "--context-root",
                                    str(work),
                                    *tag_args,
                                    "--migrate",
                                    "--write",
                                    "--json",
                                ]
                            )
                        self.assertEqual(rc2, 0)
                        payload = json.loads(second_out.getvalue())
                        self.assertFalse(payload["written"])
                        self.assertEqual(payload["diff"], "")
                        self.assertTrue(payload["drift"]["is_current"])
                        self.assertEqual(
                            payload["drift"]["target_contract_version"], "v6"
                        )

        # Worker-enrolled receipt-headed v6 caller stays current and never downgrades.
        receipt_caller = (
            "# ReviewSensei v6 installation ID: 42\n"
            "# ReviewSensei v6 repository ID: 101\n"
            f"# ReviewSensei v6 enrollment receipt: {'B' * 43}\n"
            + expected_caller.decode("utf-8")
        )
        drift_v5 = inspect_installed_caller_drift(
            receipt_caller, public_workflow_tag="v5"
        )
        drift_v6 = inspect_installed_caller_drift(
            receipt_caller, public_workflow_tag="v6"
        )
        self.assertTrue(drift_v5.is_current)
        self.assertTrue(drift_v6.is_current)
        self.assertEqual(drift_v5.target_contract_version, "v6")
        self.assertEqual(
            migrate_caller_preserving_customizations(
                receipt_caller, public_workflow_tag="v5"
            ),
            (receipt_caller, ""),
        )


class V6DisabledControlsPreservationTests(_MatrixTestBase):
    """Explicit disabled-control preservation across migration, planning, and runtime."""

    def test_v6_migration_preserves_disabled_controls_byte_for_byte(self):
        v5_caller = V5_EXAMPLE.read_bytes()
        policies = (
            ("writes-false", b"schema: 1\ngithub:\n  writes: false\n"),
            (
                "all-disabled",
                b"schema: 1\ngithub:\n  automatic_reviews: false\n  writes: false\n  mentions: false\n  learning: disabled\n  artifacts: none\n  operation_entry: disabled\n",
            ),
            (
                "custom-comments-preserved",
                b"# operator header\nschema: 1\ngithub:\n  writes: false  # explicit off\n  mentions: false\n",
            ),
        )
        for label, policy_bytes in policies:
            with self.subTest(policy=label):
                work = Path(self.sandbox.enter_context(tempfile.TemporaryDirectory()))
                caller = work / CALLER_PATH
                caller.parent.mkdir(parents=True)
                caller.write_bytes(v5_caller)
                uninstall = caller.with_name("review-sensei-uninstall.yml")
                uninstall.write_bytes(b"# custom uninstall\n")
                policy = work / ".reviewsensei.yml"
                policy.write_bytes(policy_bytes)

                with redirect_stdout(io.StringIO()):
                    rc = cli(
                        [
                            "setup",
                            "--context-root",
                            str(work),
                            "--public-workflow-tag",
                            "v6",
                            "--migrate",
                            "--write",
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(policy.read_bytes(), policy_bytes)
                self.assertEqual(uninstall.read_bytes(), b"# custom uninstall\n")

        # Retired flat config import preserves explicit disabled flags without enabling writes.
        imported = import_legacy_setup_configuration(
            "github_writes: false\nauto_review: false\nmention_replies: false\nlearning_proposals: false\nupload_artifacts: false\n"
        )
        self.assertIn("  writes: false\n", imported.content)
        self.assertIn("  automatic_reviews: false\n", imported.content)
        self.assertIn("  mentions: false\n", imported.content)
        self.assertIn("  learning: disabled\n", imported.content)
        self.assertIn("  artifacts: none\n", imported.content)

    def test_disabled_controls_prevent_writes_and_execution(self):
        slug, repo_id, pr_number, head_sha = "acme/widgets", 17, 42, "a" * 40
        actor = {"id": 81, "login": "maintainer", "type": "User"}
        policy_root = self.repo / "policy"
        policy_root.mkdir()

        # 1. github.writes: false + automatic_reviews: true -> read-only summary, zero App calls.
        (policy_root / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: false\n  automatic_reviews: true\n",
            encoding="utf-8",
            newline="\n",
        )
        batch = V6PlannedBatch(
            "b0", "@@ -1 +1 @@\n-old\n+new", "b" * 64, 32, ("app.py",), ("h0",), ()
        )
        service = SimpleNamespace(
            review=Mock(
                return_value=ReviewResult(
                    summary="Read-only check",
                    comments=(),
                    provider="fixture",
                    model="fixture",
                    review_status="complete",
                )
            )
        )
        context = V6FreshAnalysisContext(
            owner="acme",
            repo="widgets",
            pull_request=pr_number,
            pr_title="Test",
            base_sha="b" * 40,
            merge_base_sha="b" * 40,
            head_sha=head_sha,
            inventory_sha256="c" * 64,
            inventory=(),
            non_text_changes=(),
            policy_digest="d" * 64,
            configuration_digest="e" * 64,
            max_provider_calls=1,
            planned_batches=(batch,),
            all_expected_hunk_ids=("h0",),
            sub_hunks_by_parent={},
            combined_diff_sha256="f" * 64,
            provider_name="fixture",
            model_name="fixture",
            service=service,
        )
        coordinator = Mock(spec=["status"])
        coordinator.status.return_value = SimpleNamespace(state="IDLE", slot_key="slot")
        app_factory = Mock(
            side_effect=AssertionError("writes=false must not mint App token")
        )
        runner = V6PilotRunner(
            coordinator=coordinator,
            workflow_token_transport=Mock(spec=["request"]),
            app_transport_factory=app_factory,
        )
        summary: list[str] = []
        config = V6PilotRunConfig(
            owner="acme",
            repo="widgets",
            repository_id=repo_id,
            pull_request=pr_number,
            head_sha=head_sha,
            operation_id="op-ro",
            analyze_fresh_pr=True,
            policy_root=policy_root,
            fresh_analysis_context_loader=lambda: context,
            pre_publish_head_verifier=Mock(),
            step_summary_sink=summary.append,
        )
        outcome = runner.run(config)
        self.assertEqual(outcome.status, "analyzed")
        self.assertEqual(outcome.model_calls_started, 1)
        app_factory.assert_not_called()

        # 2. automatic_reviews: false, mentions: false, operation_entry: disabled in planner & runner.
        cases = (
            (
                "auto-reviews-disabled",
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: false\n  automatic_reviews: false\n",
                "pull_request",
                "@reviewsensei explain",
                "false",
                "v6_policy_automatic_reviews_disabled",
            ),
            (
                "mentions-disabled",
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  mentions: false\n",
                "issue_comment",
                "@reviewsensei explain",
                "false",
                "v6_policy_mentions_disabled",
            ),
            (
                "mentions-disabled-allows-rescan",
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  mentions: false\n",
                "issue_comment",
                "@sensei rescan",
                "true",
                None,
            ),
            (
                "operation-entry-disabled-pr",
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  operation_entry: disabled\n  writes: true\n  automatic_reviews: true\n  mentions: true\n",
                "pull_request",
                "@reviewsensei explain",
                "false",
                "v6_policy_operation_entry_disabled",
            ),
            (
                "operation-entry-disabled-dispatch",
                "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  operation_entry: disabled\n  writes: true\n  automatic_reviews: true\n",
                "workflow_dispatch",
                "@reviewsensei explain",
                "false",
                "v6_policy_operation_entry_disabled",
            ),
        )
        for label, cfg_text, event_kind, body, expected_enabled, expected_diag in cases:
            with self.subTest(control=label):
                (policy_root / ".reviewsensei.yml").write_text(
                    cfg_text, encoding="utf-8", newline="\n"
                )
                payload, _r, pull, comment = _event_payload(
                    event_kind=event_kind,
                    slug=slug,
                    repo_id=repo_id,
                    pr_number=pr_number,
                    head_sha=head_sha,
                    actor=actor,
                    comment_body=body,
                )
                event_file = self.repo / f"{label}.json"
                event_file.write_text(
                    json.dumps(payload), encoding="utf-8", newline="\n"
                )
                out_file = self.repo / f"{label}.out"
                env = {
                    "GITHUB_EVENT_NAME": event_kind,
                    "GITHUB_REF": (
                        f"refs/pull/{pr_number}/merge"
                        if event_kind in {"pull_request", "pull_request_review_comment"}
                        else "refs/heads/main"
                    ),
                    "GITHUB_ACTOR": "maintainer",
                    "GITHUB_ACTOR_ID": "81",
                    "GITHUB_TRIGGERING_ACTOR": "maintainer",
                    "GITHUB_TOKEN": "fixture",
                    "GITHUB_API_URL": "https://github.invalid",
                    "GITHUB_REPOSITORY": slug,
                    "GITHUB_REPOSITORY_ID": str(repo_id),
                    "GITHUB_EVENT_PATH": str(event_file),
                    "GITHUB_OUTPUT": str(out_file),
                    "POLICY_ROOT": str(policy_root),
                    "REPOSITORY": slug,
                    "REPOSITORY_ID": str(repo_id),
                    "PULL_REQUEST": str(pr_number),
                    "HEAD_SHA": head_sha if event_kind == "pull_request" else "",
                    "EVENT_KIND": event_kind,
                }
                responses = {
                    f"/repos/{slug}/pulls/{pr_number}": pull,
                    f"/repos/{slug}/collaborators/maintainer/permission": {
                        "permission": "write",
                        "user": actor,
                    },
                    f"/repos/{slug}/issues/comments/{comment['id']}": comment,
                }
                with (
                    patch.dict(os.environ, env, clear=True),
                    patch.object(
                        GitHubHttp,
                        "request",
                        side_effect=lambda m, p, *, token: (200, responses[p]),
                    ),
                ):
                    run_planner()
                parsed = dict(
                    line.split("=", 1)
                    for line in out_file.read_text(encoding="utf-8").splitlines()
                )
                self.assertEqual(parsed["enabled"], expected_enabled)
                if expected_diag is not None:
                    effect = (
                        "issue_reply"
                        if event_kind == "issue_comment"
                        else "pr_review_publish"
                    )
                    res = runner.run(
                        replace(
                            config,
                            event=GitHubEventKind(event_kind),
                            effect_kind=effect,
                        )
                    )
                    self.assertEqual(res.status, "skipped")
                    self.assertEqual(res.diagnostic, expected_diag)
                    self.assertEqual(res.model_calls_started, 0)


class V6CustomFutureUnknownCallerNoWriteTests(_MatrixTestBase):
    """Custom, future, and unknown callers must fail closed with zero writes."""

    def test_custom_future_and_unknown_callers_never_overwrite(self):
        canonical_v6 = (ROOT / CALLER_PATH).read_text(encoding="utf-8")
        v5_text = V5_EXAMPLE.read_text(encoding="utf-8")
        released_switch = (
            WORKER_FIXTURES / "released-v4-resolve-trigger-runner-switch.yml"
        ).read_text(encoding="utf-8")
        receipt = (
            "# ReviewSensei v6 installation ID: 12\n"
            "# ReviewSensei v6 repository ID: 34\n"
            f"# ReviewSensei v6 enrollment receipt: {'a' * 43}\n"
        )
        matrix = (
            (
                "custom-v5-comment",
                v5_text + "# local team override\n",
                "unrecognized caller",
            ),
            (
                "custom-v5-hosted-runner",
                v5_text.replace(
                    "\n    with:\n",
                    "\n    with:\n      hosted_runner: custom-linux\n",
                    1,
                ),
                "unrecognized caller",
            ),
            (
                "custom-v5-runs-on",
                v5_text.replace(
                    "    runs-on: ubuntu-latest\n", "    runs-on: custom-runner\n", 1
                ),
                "unrecognized caller",
            ),
            (
                "custom-v6-secret",
                canonical_v6.replace("secrets.OPENAI_API_KEY", "secrets.CORP_KEY"),
                "unrecognized caller",
            ),
            (
                "custom-v6-runner",
                canonical_v6.replace(
                    "      event: ${{ github.event_name }}\n",
                    "      event: ${{ github.event_name }}\n      hosted_runner: corp-linux\n",
                ),
                "unrecognized caller",
            ),
            (
                "custom-v6-main-ref",
                canonical_v6.replace(
                    "review-sensei-v6.yml@v6", "review-sensei-v6.yml@main"
                ),
                "unrecognized caller",
            ),
            (
                "edited-receipt-v6",
                receipt + canonical_v6 + "# operator note\n",
                "unrecognized caller",
            ),
            (
                "midfile-receipt-v6",
                canonical_v6 + receipt,
                "unrecognized caller",
            ),
            (
                "future-version-6",
                v5_text.replace(
                    "# ReviewSensei setup version: 5", "# ReviewSensei setup version: 6"
                ),
                "unrecognized caller",
            ),
            (
                "future-version-99",
                "# ReviewSensei setup version: 99\nname: ReviewSensei review\n",
                "unrecognized caller",
            ),
            (
                "malformed-version-marker",
                "# ReviewSensei setup version: next\nname: ReviewSensei review\n",
                "unrecognized caller",
            ),
            (
                "unrelated-ci",
                "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
                "unrecognized caller",
            ),
            ("empty-workflow", "", "unrecognized caller"),
            (
                "released-v4-runner-switch",
                released_switch,
                "v6_setup_runner_selection_requires_manual_migration",
            ),
        )
        policy_bytes = b"schema: 1\ngithub:\n  writes: false\n"
        for label, content, expected_err in matrix:
            with self.subTest(caller=label):
                work = Path(self.sandbox.enter_context(tempfile.TemporaryDirectory()))
                caller = work / CALLER_PATH
                caller.parent.mkdir(parents=True)
                raw = content.encode("utf-8")
                caller.write_bytes(raw)
                policy = work / ".reviewsensei.yml"
                policy.write_bytes(policy_bytes)

                with self.assertRaisesRegex(GitHubSetupError, expected_err):
                    migrate_caller_preserving_customizations(
                        content, public_workflow_tag="v6"
                    )
                with (
                    patch.object(
                        Path,
                        "write_bytes",
                        side_effect=AssertionError("no-write violated"),
                    ),
                    patch.object(
                        Path,
                        "write_text",
                        side_effect=AssertionError("no-write violated"),
                    ),
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO()) as err,
                ):
                    rc = cli(
                        [
                            "setup",
                            "--context-root",
                            str(work),
                            "--public-workflow-tag",
                            "v6",
                            "--migrate",
                            "--write",
                        ]
                    )
                self.assertNotEqual(rc, 0)
                self.assertIn(expected_err, err.getvalue())
                self.assertEqual(caller.read_bytes(), raw)
                self.assertEqual(policy.read_bytes(), policy_bytes)

        # Customized v6 caller also refuses downgrade when setup runs with default tag (v5).
        customized_v6 = canonical_v6.replace(
            "secrets.OPENAI_API_KEY", "secrets.CORP_KEY"
        )
        drift = inspect_installed_caller_drift(customized_v6, public_workflow_tag="v5")
        self.assertEqual(drift.target_contract_version, "v6")
        self.assertFalse(drift.is_current)
        with self.assertRaisesRegex(GitHubSetupError, "unrecognized caller"):
            migrate_caller_preserving_customizations(
                customized_v6, public_workflow_tag="v5"
            )


class V6LegacyV5RejectionFixturesTests(_MatrixTestBase):
    """Legacy v5 input/env/config rejection and caller/runner drift matrix."""

    def test_retired_v5_inputs_and_old_caller_runner_drift_are_rejected(self):
        callee = surface.workflow_data((ROOT / CALLEE_PATH).read_text(encoding="utf-8"))
        call = callee["on"]["workflow_call"]
        v6_inputs = call["inputs"]
        v6_required = {
            name for name, spec in v6_inputs.items() if spec.get("required") is True
        }
        v6_secrets = call["secrets"]

        # Historical v4/v5 incompatible pairs.
        pairs = json.loads(
            (LEGACY_FIXTURES / "incompatible-caller-pairs.json").read_bytes()
        )
        for row, retired in zip(pairs, ("model", "review_mode"), strict=True):
            caller, runner = row["caller"], row["runner"]
            with (
                self.subTest(historical=caller["commit"], retired=retired),
                self.assertRaisesRegex(
                    ValueError, rf"undeclared workflow input\(s\): {retired}$"
                ),
            ):
                surface._validate_caller_jobs(
                    {
                        "jobs": {
                            "review": {
                                "uses": caller["uses"],
                                "with": dict.fromkeys(caller["inputs"]),
                                "secrets": dict.fromkeys(caller["secrets"]),
                            }
                        }
                    },
                    workflow_fragment="/.github/workflows/review-sensei-run.yml@",
                    inputs=dict.fromkeys(runner["inputs"]),
                    required_inputs=set(runner["required"]),
                    secrets=dict.fromkeys(runner["secrets"]),
                )

        # Every retired v5 input is rejected by the v6 reusable workflow contract.
        retired_v5_inputs = (
            "model",
            "review_mode",
            "provider_mode",
            "provider_profile",
            "allow_unqualified_profile",
            "mode",
            "operation",
            "base_ref",
            "base_sha",
            "head_ref",
            "source_kind",
            "source_comment_id",
            "source_updated_at",
            "root_comment_id",
            "review_sensei_version",
            "pull_request_title",
            "stages_dir",
            "categories_dir",
            "enable_review",
            "enable_auto_approve",
            "enable_learning_proposals",
            "enable_github_writes",
            "enable_learning_prs",
            "enable_mention_replies",
            "upload_artifacts",
        )
        base_v6_with = {name: "fixture" for name in v6_required}
        for retired_input in retired_v5_inputs:
            with (
                self.subTest(retired_input=retired_input),
                self.assertRaisesRegex(
                    ValueError, rf"undeclared workflow input\(s\): {retired_input}$"
                ),
            ):
                surface._validate_caller_jobs(
                    {
                        "jobs": {
                            "review": {
                                "uses": f"malsabbagh/review-sensei/{CALLEE_PATH}@v6",
                                "with": {**base_v6_with, retired_input: "legacy"},
                                "secrets": dict.fromkeys(
                                    EXPECTED_SECRETS, "${{ secrets.X }}"
                                ),
                            }
                        }
                    },
                    workflow_fragment=f"/{CALLEE_PATH}@",
                    inputs=v6_inputs,
                    required_inputs=v6_required,
                    secrets=v6_secrets,
                )

        # Legacy SetupPlanBuilder cannot emit v6 proposals.
        with self.assertRaisesRegex(GitHubSetupError, "v6 migration CLI"):
            SetupPlanBuilder(public_workflow_tag="v6")

        # Legacy v5 environment variables and retired .github/review-sensei/config.yml are ignored.
        slug, repo_id, pr_number, head_sha = "acme/widgets", 17, 42, "a" * 40
        actor = {"id": 81, "login": "maintainer", "type": "User"}
        payload, _r, pull, _c = _event_payload(
            event_kind="pull_request",
            slug=slug,
            repo_id=repo_id,
            pr_number=pr_number,
            head_sha=head_sha,
            actor=actor,
        )
        event_file = self.repo / "legacy_ignore.json"
        event_file.write_text(json.dumps(payload), encoding="utf-8", newline="\n")
        policy_root = self.repo / "legacy_policy"
        (policy_root / ".github/review-sensei").mkdir(parents=True)
        (policy_root / ".github/review-sensei/config.yml").write_text(
            "provider_mode: cloud\nmodel: retired-model\ngithub_writes: true\n",
            encoding="utf-8",
            newline="\n",
        )
        (policy_root / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: false\n",
            encoding="utf-8",
            newline="\n",
        )
        out_file = self.repo / "legacy_ignore.out"
        env = {
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REF": f"refs/pull/{pr_number}/merge",
            "GITHUB_TOKEN": "fixture",
            "GITHUB_API_URL": "https://github.invalid",
            "GITHUB_REPOSITORY": slug,
            "GITHUB_REPOSITORY_ID": str(repo_id),
            "GITHUB_EVENT_PATH": str(event_file),
            "GITHUB_OUTPUT": str(out_file),
            "POLICY_ROOT": str(policy_root),
            "REPOSITORY": slug,
            "REPOSITORY_ID": str(repo_id),
            "PULL_REQUEST": str(pr_number),
            "HEAD_SHA": head_sha,
            "EVENT_KIND": "pull_request",
            "REVIEWSENSEI_PROVIDER_MODE": "cloud",
            "REVIEWSENSEI_LOCAL_MODEL": "retired-local",
            "REVIEWSENSEI_CLOUD_MODEL": "retired-cloud",
            "REVIEWSENSEI_PROVIDER_PROFILE": "cloud-balanced",
            "REVIEWSENSEI_REVIEW_MODE": "strict",
            "REVIEWSENSEI_AUTO_REVIEW": "true",
            "REVIEWSENSEI_GITHUB_WRITES": "true",
        }
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(GitHubHttp, "request", return_value=(200, pull)),
        ):
            run_planner()
        outputs = dict(
            line.split("=", 1)
            for line in out_file.read_text(encoding="utf-8").splitlines()
        )
        self.assertEqual(outputs["runner_kind"], "local")
        self.assertEqual(outputs["credential"], "")


class V6TwoChannelContractMatrixTests(_MatrixTestBase):
    """Two-channel contract parity & mismatch matrix (@v6 main vs @v6-stable releases)."""

    PROMOTE_STABLE_PATH = ".github/workflows/promote-v6-stable.yml"
    QUALIFY_STABLE_PATH = ".github/workflows/v6-stable-qualification.yml"
    PROMOTE_SOURCE_PATH = ".github/workflows/promote-v6-source.yml"
    STABLE_INSTALL_SCRIPT = "scripts/install_v6_stable_runner.sh"

    @staticmethod
    def _extract_channel_router_bash(step_run: str) -> str:
        """Extract the exact workflow-ref & canary routing block from review-sensei-v6.yml."""
        start_marker = (
            'if [[ "$REVIEW_SENSEI_WORKFLOW_REF" != '
            "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@?* ]]; then"
        )
        start = step_run.index(start_marker)
        tail = step_run[start:]
        end_marker = "\nfi\n"
        # Match the outer routing block ending right after the source/stable branch.
        branch_pos = tail.index(
            'if [[ "$REVIEW_SENSEI_WORKFLOW_REF" == '
            '"malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6-stable"'
        )
        after_branch = tail.index(end_marker, branch_pos) + len(end_marker)
        return tail[:after_branch]

    def test_two_channel_caller_ref_parity_and_rejection_of_drifted_refs(self):
        bare_text = (ROOT / CALLER_PATH).read_text(encoding="utf-8")
        self.assertEqual(bare_text.count("review-sensei-v6.yml@v6\n"), 1)
        stable_text = bare_text.replace(
            "review-sensei-v6.yml@v6\n", "review-sensei-v6.yml@v6-stable\n", 1
        )
        bare_doc = surface.workflow_data(bare_text)
        stable_doc = surface.workflow_data(stable_text)

        # Everything except the single channel tag in jobs.review.uses must be identical.
        bare_uses = bare_doc["jobs"]["review"].pop("uses")
        stable_uses = stable_doc["jobs"]["review"].pop("uses")
        self.assertEqual(
            bare_uses,
            f"malsabbagh/review-sensei/{CALLEE_PATH}@v6",
        )
        self.assertEqual(
            stable_uses,
            f"malsabbagh/review-sensei/{CALLEE_PATH}@v6-stable",
        )
        self.assertEqual(bare_doc, stable_doc)

        # Both @v6 and @v6-stable are recognized as current v6 callers.
        for label, text in (("v6", bare_text), ("v6-stable", stable_text)):
            with self.subTest(current_channel=label):
                for target_tag in ("v5", "v6", "v6-stable"):
                    drift = inspect_installed_caller_drift(
                        text, public_workflow_tag=target_tag
                    )
                    self.assertTrue(drift.is_current)
                    self.assertEqual(drift.contract_version, "v6")
                    self.assertEqual(drift.target_contract_version, "v6")
                    self.assertEqual(
                        migrate_caller_preserving_customizations(
                            text, public_workflow_tag=target_tag
                        ),
                        (text, ""),
                    )

        # Drifted, sunset, full-ref, pinned, and receipt-headed stable refs fail closed.
        receipt = (
            "# ReviewSensei v6 installation ID: 42\n"
            "# ReviewSensei v6 repository ID: 101\n"
            f"# ReviewSensei v6 enrollment receipt: {'R' * 43}\n"
        )
        drifted_callers = (
            (
                "sunset-v5-tag",
                bare_text.replace("@v6\n", "@v5\n", 1),
            ),
            (
                "unknown-v6-next",
                bare_text.replace("@v6\n", "@v6-next\n", 1),
            ),
            (
                "unknown-v6-canary",
                bare_text.replace("@v6\n", "@v6-canary\n", 1),
            ),
            (
                "full-ref-v6-stable",
                bare_text.replace("@v6\n", "@refs/tags/v6-stable\n", 1),
            ),
            (
                "pinned-semver-tag",
                bare_text.replace("@v6\n", "@v0.9.5\n", 1),
            ),
            (
                "branch-main-ref",
                bare_text.replace("@v6\n", "@main\n", 1),
            ),
            (
                "raw-commit-sha",
                bare_text.replace("@v6\n", f"@{'a' * 40}\n", 1),
            ),
            (
                "wrong-workflow-on-stable",
                stable_text.replace("review-sensei-v6.yml", "review-sensei-run.yml", 1),
            ),
            (
                "receipt-headed-stable-caller",
                receipt + stable_text,
            ),
        )
        for label, bad_text in drifted_callers:
            for target_tag in ("v6", "v6-stable"):
                with self.subTest(drifted=label, target_tag=target_tag):
                    drift = inspect_installed_caller_drift(
                        bad_text, public_workflow_tag=target_tag
                    )
                    self.assertFalse(drift.is_current)
                    expected_target = (
                        "5.2" if label == "wrong-workflow-on-stable" else "v6"
                    )
                    self.assertEqual(drift.target_contract_version, expected_target)
                    with self.assertRaisesRegex(
                        GitHubSetupError, "unrecognized caller"
                    ):
                        migrate_caller_preserving_customizations(
                            bad_text, public_workflow_tag=target_tag
                        )

        # Repository source surface accepts @v6 only and rejects @v6-stable and @v5.
        callee_bytes = (ROOT / CALLEE_PATH).read_bytes()
        for label, text in (
            ("stable-in-source", stable_text),
            ("v5-in-source", bare_text.replace("@v6\n", "@v5\n", 1)),
        ):
            with self.subTest(surface_reject=label):
                sandbox_root = Path(
                    self.sandbox.enter_context(tempfile.TemporaryDirectory())
                )
                (sandbox_root / ".github/workflows").mkdir(parents=True)
                (sandbox_root / CALLER_PATH).write_text(
                    text, encoding="utf-8", newline="\n"
                )
                (sandbox_root / CALLEE_PATH).write_bytes(callee_bytes)
                with self.assertRaises(ValueError):
                    surface.validate_v6_source_surface(sandbox_root)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash")
    def test_review_sensei_v6_two_channel_install_routing_and_canary_identity_gate(
        self,
    ):
        callee = surface.workflow_data((ROOT / CALLEE_PATH).read_text(encoding="utf-8"))
        plan_step = next(
            step
            for step in callee["jobs"]["plan"]["steps"]
            if step.get("id") == "entry"
        )
        install_step = next(
            step
            for step in callee["jobs"]["v6"]["steps"]
            if step.get("id") == "runner-install"
        )
        receipt_step = next(
            step
            for step in callee["jobs"]["v6"]["steps"]
            if step.get("name") == "Retain canary package receipt"
        )
        # Retain canary receipt only for verified published pair on the exact canary repo/id.
        receipt_if = receipt_step["if"]
        for needle in (
            "steps.runner-install.outputs.verified_published_pair == 'true'",
            "github.repository == 'malsabbagh/review-sensei-stable-canary'",
            "github.repository_id == '1492927857'",
        ):
            self.assertIn(needle, receipt_if)
        # runner-install must record verified_published_pair=true and exit before source pip wheel.
        install_run = install_step["run"]
        self.assertIn(
            'echo "verified_published_pair=true" >> "$GITHUB_OUTPUT"\n  exit 0',
            install_run,
        )
        self.assertLess(
            install_run.index("install_v6_stable_runner.sh"),
            install_run.index("pip wheel"),
        )

        # Verify plan and v6 share the exact same stable-release regex & canary guard.
        plan_block = self._extract_channel_router_bash(plan_step["run"])
        install_block = self._extract_channel_router_bash(install_step["run"])
        for block in (plan_block, install_block):
            self.assertIn(
                "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6-stable",
                block,
            )
            self.assertIn("install_v6_stable_runner.sh", block)

        # Execute each extracted routing block against stubbed commands (zero network).
        bash = shutil.which("bash")
        assert bash is not None
        stub_dir = Path(self.sandbox.enter_context(tempfile.TemporaryDirectory()))
        (stub_dir / "source/scripts").mkdir(parents=True)
        (stub_dir / "src_checkout/scripts").mkdir(parents=True)
        (stub_dir / "review-sensei-v6-venv/bin").mkdir(parents=True)
        (stub_dir / "v6-plan/bin").mkdir(parents=True)
        for script_path in (
            stub_dir / "source/scripts/install_v6_stable_runner.sh",
            stub_dir / "src_checkout/scripts/install_v6_stable_runner.sh",
        ):
            script_path.write_text(
                'echo "ROUTE=stable" >> "$MARKER"\n', encoding="utf-8"
            )
        bin_dir = stub_dir / "bin"
        bin_dir.mkdir()
        git_stub = bin_dir / "git"
        git_stub.write_text(
            "#!/usr/bin/env bash\necho " + ("c" * 40) + "\n", encoding="utf-8"
        )
        git_stub.chmod(0o755)
        py_stub = bin_dir / "python"
        py_stub.write_text(
            "#!/usr/bin/env bash\n"
            'if [[ "$1" == "-m" && "$2" == "venv" ]]; then\n'
            '  echo "ROUTE=source" >> "$MARKER"\n'
            'elif [[ "$1" == "-I" && "$2" == "-m" && "$3" == "venv" ]]; then\n'
            '  echo "ROUTE=source" >> "$MARKER"\n'
            "fi\n",
            encoding="utf-8",
        )
        py_stub.chmod(0o755)
        for py_bin in (
            stub_dir / "v6-plan/bin/python",
            stub_dir / "review-sensei-v6-venv/bin/python",
            stub_dir / "review-sensei-v6-venv/bin/pip",
            stub_dir / "review-sensei-v6-venv/bin/review-sensei-github",
        ):
            py_bin.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            py_bin.chmod(0o755)

        canonical_ref = (
            "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml"
        )
        cases = (
            (
                "bare-v6-source",
                "acme/widgets",
                "17",
                f"{canonical_ref}@refs/tags/v6",
                "source",
                None,
            ),
            (
                "branch-main-source",
                "acme/widgets",
                "17",
                f"{canonical_ref}@refs/heads/main",
                "source",
                None,
            ),
            (
                "stable-tag-wheel",
                "acme/widgets",
                "17",
                f"{canonical_ref}@refs/tags/v6-stable",
                "stable",
                None,
            ),
            (
                "canary-exact-semver-wheel",
                "malsabbagh/review-sensei-stable-canary",
                "1492927857",
                f"{canonical_ref}@refs/tags/v0.9.5",
                "stable",
                None,
            ),
            (
                "canary-wrong-repo-id",
                "malsabbagh/review-sensei-stable-canary",
                "999999",
                f"{canonical_ref}@refs/tags/v0.9.5",
                None,
                "stable canary repository identity does not match",
            ),
            (
                "non-canary-semver-stays-source",
                "acme/widgets",
                "17",
                f"{canonical_ref}@refs/tags/v0.9.5",
                "source",
                None,
            ),
            (
                "canary-prerelease-stays-source",
                "malsabbagh/review-sensei-stable-canary",
                "1492927857",
                f"{canonical_ref}@refs/tags/v0.9.5-rc.1",
                "source",
                None,
            ),
            (
                "canary-v5-stays-source",
                "malsabbagh/review-sensei-stable-canary",
                "1492927857",
                f"{canonical_ref}@refs/tags/v5",
                "source",
                None,
            ),
            (
                "wrong-workflow-path-rejected",
                "acme/widgets",
                "17",
                "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@refs/tags/v6-stable",
                None,
                "unexpected v6 reusable workflow reference",
            ),
            (
                "wrong-owner-rejected",
                "acme/widgets",
                "17",
                "evil/review-sensei/.github/workflows/review-sensei-v6.yml@refs/tags/v6-stable",
                None,
                "unexpected v6 reusable workflow reference",
            ),
            (
                "empty-ref-suffix-rejected",
                "acme/widgets",
                "17",
                f"{canonical_ref}@",
                None,
                "unexpected v6 reusable workflow reference",
            ),
        )
        for lane, block in (("plan", plan_block), ("v6-install", install_block)):
            # Map install_step variables into our isolated stub paths.
            wrapper = (
                "set -euo pipefail\n"
                f'src_checkout="{stub_dir}/src_checkout"\n'
                f'workflow_commit="{"c" * 40}"\n'
                f'wheel_dir="{stub_dir}/wheels"\n'
                f'python_bin="{stub_dir}/v6-plan/bin/python"\n'
                f"{block}\n"
                'if [[ "${ROUTE_CHECK:-}" == "install" ]]; then echo "ROUTE=source" >> "$MARKER"; fi\n'
            )
            for (
                label,
                repo_slug,
                repo_id,
                wf_ref,
                expected_route,
                expected_err,
            ) in cases:
                with self.subTest(lane=lane, case=label):
                    marker = self.repo / f"{lane}-{label}.marker"
                    marker.unlink(missing_ok=True)
                    gh_out = self.repo / f"{lane}-{label}.out"
                    gh_out.unlink(missing_ok=True)
                    run_env = {
                        "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                        "GITHUB_REPOSITORY": repo_slug,
                        "GITHUB_REPOSITORY_ID": repo_id,
                        "REVIEW_SENSEI_WORKFLOW_REF": wf_ref,
                        "GITHUB_WORKSPACE": str(stub_dir / "workspace"),
                        "RUNNER_TEMP": str(stub_dir),
                        "GITHUB_OUTPUT": str(gh_out),
                        "MARKER": str(marker),
                        "ROUTE_CHECK": "install" if lane == "v6-install" else "plan",
                    }
                    # Plan uses "$GITHUB_WORKSPACE/v6-source".
                    ws_link = stub_dir / "workspace/v6-source"
                    if not ws_link.exists():
                        ws_link.parent.mkdir(parents=True, exist_ok=True)
                        ws_link.symlink_to(stub_dir / "source")
                    run_script = wrapper
                    res = subprocess.run(
                        [bash, "-c", run_script],
                        env=run_env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if expected_err is not None:
                        self.assertNotEqual(res.returncode, 0)
                        self.assertIn(expected_err, res.stderr)
                        self.assertFalse(marker.exists())
                    else:
                        self.assertEqual(res.returncode, 0, res.stderr)
                        routes = marker.read_text(encoding="utf-8").splitlines()
                        self.assertEqual(routes, [f"ROUTE={expected_route}"])
                        if lane == "v6-install" and expected_route == "stable":
                            self.assertEqual(
                                gh_out.read_text(encoding="utf-8"),
                                "verified_published_pair=true\n",
                            )
                        elif gh_out.exists():
                            self.assertNotIn(
                                "verified_published_pair=true",
                                gh_out.read_text(encoding="utf-8"),
                            )

        # scripts/install_v6_stable_runner.sh enforces binary-only, fresh dirs, and 2 URLs.
        install_sh = (ROOT / self.STABLE_INSTALL_SCRIPT).read_text(encoding="utf-8")
        for needle in (
            "Stable runner requires fresh staging, verifier, and runtime paths",
            "--only-binary=:all:",
            "--index-url https://pypi.org/simple",
            'if [[ "${#verified_wheels[@]}" != 2 ]]; then',
            "-I -m pip check",
        ):
            self.assertIn(needle, install_sh)

    def test_promote_and_qualification_workflows_enforce_two_channel_isolation(self):
        # All three channel-governance workflows must pin third-party Actions by SHA.
        for wf_path in (
            self.PROMOTE_STABLE_PATH,
            self.QUALIFY_STABLE_PATH,
            self.PROMOTE_SOURCE_PATH,
        ):
            with self.subTest(action_pins=wf_path):
                text = (ROOT / wf_path).read_text(encoding="utf-8")
                self.assertEqual(surface.check_workflow_text(text, source=wf_path), [])

        # 1. promote-v6-stable.yml: automated release workflow_run or owner dispatch,
        # read-only top level, isolated canary driver App, and leased review-sensei signer.
        promote_stable_text = (ROOT / self.PROMOTE_STABLE_PATH).read_text(
            encoding="utf-8"
        )
        promote_stable = surface.workflow_data(promote_stable_text)
        self.assertEqual(
            set(promote_stable["on"]), {"workflow_run", "workflow_dispatch"}
        )
        self.assertEqual(
            promote_stable["on"]["workflow_run"]["workflows"],
            ["Release", "Release review-sensei-github"],
        )
        self.assertIs(
            promote_stable["on"]["workflow_dispatch"]["inputs"]["promote"]["default"],
            False,
        )
        self.assertEqual(
            promote_stable["permissions"], {"contents": "read", "actions": "read"}
        )
        self.assertEqual(promote_stable["cache-mode"], "none")
        for job_name in ("resolve", "sign"):
            cond = promote_stable["jobs"][job_name]["if"]
            for needle in (
                "github.repository == 'malsabbagh/review-sensei'",
                "github.repository_id == '1336322077'",
                "github.ref == 'refs/heads/main'",
                "github.run_attempt == '1'",
                "github.actor == 'malsabbagh'",
                "github.triggering_actor == 'malsabbagh'",
                "workflow_dispatch",
                "workflow_run",
            ):
                self.assertIn(needle, cond)
        for canary_job_name in ("canary-pre", "canary-post"):
            canary_job = promote_stable["jobs"][canary_job_name]
            self.assertEqual(canary_job["environment"], "stable-canary-driver")
            self.assertNotIn("RELEASE_DOCS_", json.dumps(canary_job))
            self.assertNotIn("RELEASE_SIGNING_", json.dumps(canary_job))
            canary_token_step = next(
                s for s in canary_job["steps"] if s.get("id") == "canary-token"
            )
            self.assertEqual(canary_token_step["with"]["owner"], "malsabbagh")
            self.assertEqual(
                canary_token_step["with"]["repositories"],
                "review-sensei-stable-canary",
            )
            self.assertEqual(canary_token_step["with"]["permission-contents"], "write")
            self.assertEqual(canary_token_step["with"]["permission-workflows"], "write")
            self.assertEqual(
                canary_token_step["with"]["permission-pull-requests"], "write"
            )
            self.assertIs(canary_token_step["with"]["skip-token-revoke"], False)
            self.assertIn("STABLE_CANARY_PAT", json.dumps(canary_job))
            self.assertIn("STABLE_CANARY_AUTH_MODE", json.dumps(canary_job))
        sign_job = promote_stable["jobs"]["sign"]
        self.assertEqual(sign_job["environment"], "release-docs-main")
        self.assertNotIn("STABLE_CANARY_", json.dumps(sign_job))
        self.assertIn("inputs.promote", sign_job["if"])
        self.assertIn("vars.V6_STABLE_AUTO_PROMOTION == 'true'", sign_job["if"])
        self.assertIn("needs.preflight.result == 'success'", sign_job["if"])
        token_step = next(
            s for s in sign_job["steps"] if s.get("id") == "release-token"
        )
        self.assertEqual(token_step["with"]["owner"], "malsabbagh")
        self.assertEqual(token_step["with"]["repositories"], "review-sensei")
        self.assertEqual(token_step["with"]["permission-contents"], "write")
        self.assertIs(token_step["with"]["skip-token-revoke"], False)
        for job_name, job in promote_stable["jobs"].items():
            for step in job["steps"]:
                if step.get("uses", "").startswith("actions/checkout@"):
                    self.assertIs(step["with"]["persist-credentials"], False)
            if job_name in ("resolve", "preflight", "smoke"):
                self.assertNotIn("secrets.", json.dumps(job))
        self.assertEqual(
            promote_stable["jobs"]["smoke"]["needs"],
            ["resolve", "canary-pre", "preflight", "sign", "canary-post"],
        )

        # 2. v6-stable-qualification.yml: read-only, zero secrets, verified signed tag.
        qualify_text = (ROOT / self.QUALIFY_STABLE_PATH).read_text(encoding="utf-8")
        qualify = surface.workflow_data(qualify_text)
        self.assertEqual(
            qualify["permissions"], {"contents": "read", "actions": "read"}
        )
        self.assertNotIn("secrets.", json.dumps(qualify))
        self.assertEqual(
            qualify["on"]["workflow_run"]["workflows"],
            ["Release", "Release review-sensei-github"],
        )
        q_job = qualify["jobs"]["qualify-published-pair"]
        for needle in (
            "github.repository == 'malsabbagh/review-sensei'",
            "github.event.workflow_run.conclusion == 'success'",
            "github.event.workflow_run.event == 'push'",
            "github.event.workflow_run.head_repository.full_name == github.repository",
            ".github/workflows/release.yml",
            ".github/workflows/release-github.yml",
        ):
            self.assertIn(needle, q_job["if"])
        release_step = next(s for s in q_job["steps"] if s.get("id") == "release")
        self.assertIn('.type == "tag"', release_step["run"])
        self.assertIn(".verification.verified == true", release_step["run"])
        self.assertIn('.type == "commit"', release_step["run"])
        tag_regex_match = re.search(
            r'\[\[\s+!\s+"\$RELEASE_TAG"\s+=~\s+(\S+)\s+\]\]', release_step["run"]
        )
        self.assertIsNotNone(tag_regex_match)
        tag_re = re.compile(tag_regex_match.group(1))
        for valid_tag in ("v0.9.5", "github-v0.3.40", "v1.0.0"):
            self.assertIsNotNone(tag_re.fullmatch(valid_tag), valid_tag)
        for bad_tag in ("v6", "v6-stable", "v5", "v0.9.5-rc.1", "main", "v09.1.0"):
            self.assertIsNone(tag_re.fullmatch(bad_tag), bad_tag)
        for step in q_job["steps"]:
            if step.get("uses", "").startswith("actions/checkout@"):
                self.assertEqual(
                    step["with"]["ref"], "${{ steps.release.outputs.source }}"
                )
                self.assertIs(step["with"]["persist-credentials"], False)
        self.assertIn("scripts/install_v6_stable_runner.sh", qualify_text)
        self.assertIn("--stable-published", qualify_text)
        evidence = next(
            step
            for step in q_job["steps"]
            if step.get("uses", "").startswith("actions/upload-artifact@")
        )
        self.assertEqual(evidence["if"], "always()")
        for path in ("summary.json", "*.stderr.txt", "*/results.json"):
            self.assertIn("stable-installed/" + path, evidence["with"]["path"])
        self.assertNotIn("continue-on-error", q_job)
        installed_step = next(
            step
            for step in q_job["steps"]
            if "--stable-published" in step.get("run", "")
        )
        self.assertNotIn("continue-on-error", installed_step)

        # 3. promote-v6-source.yml: isolated to bare @v6 only, never references v6-stable.
        promote_source_text = (ROOT / self.PROMOTE_SOURCE_PATH).read_text(
            encoding="utf-8"
        )
        promote_source = surface.workflow_data(promote_source_text)
        self.assertEqual(
            promote_source["permissions"], {"actions": "read", "contents": "read"}
        )
        self.assertEqual(promote_source["cache-mode"], "none")
        self.assertNotIn("v6-stable", promote_source_text)
        self.assertNotIn("promote_v6_stable", promote_source_text)
        self.assertNotIn("secrets.", json.dumps(promote_source["jobs"]["admit"]))
        self.assertIn(
            "vars.V6_SOURCE_AUTO_PROMOTION == 'true'",
            promote_source["jobs"]["promote"]["if"],
        )
        for job in promote_source["jobs"].values():
            for step in job["steps"]:
                if step.get("uses", "").startswith("actions/checkout@"):
                    self.assertIs(step["with"]["persist-credentials"], False)

        # Credential isolation in review-sensei-v6.yml: plan job never sees secrets.*.
        callee = surface.workflow_data((ROOT / CALLEE_PATH).read_text(encoding="utf-8"))
        self.assertNotIn("secrets.", json.dumps(callee["jobs"]["plan"]))

    def test_stable_artifact_paths_match_actual_aborted_suite_outputs(self):
        workflow = surface.workflow_data((ROOT / self.QUALIFY_STABLE_PATH).read_text())
        steps = workflow["jobs"]["qualify-published-pair"]["steps"]
        upload = next(
            step
            for step in steps
            if step.get("uses", "").startswith("actions/upload-artifact@")
        )
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            root = temp / "stable-installed"
            root.mkdir()
            for name in ("operations", "operation_state"):
                # Request an impossible installed version. No install or external service.
                with redirect_stderr(io.StringIO()):
                    entry = qualifier.run_installed_suite(
                        sys.executable,
                        root,
                        qualifier.clean_environment(temp),
                        name,
                        "999.999.999",
                        "999.999.999",
                        mode=qualifier.STABLE_PUBLISHED,
                        wheel_source=qualifier.STABLE_PUBLISHED,
                    )
                self.assertNotEqual(entry["exit"], 0)
                self.assertIsNone(entry["total"])
                self.assertIn("receipt_error", entry)
            # upload-artifact checks the aggregate match set, not each glob.
            # If creation of the receipt itself fails, stderr still matches.
            self.assertEqual(upload["with"]["if-no-files-found"], "error")

            def matched_files():
                return {
                    path
                    for pattern in upload["with"]["path"].splitlines()
                    if pattern.startswith("${{ runner.temp }}/stable-installed/")
                    for path in temp.glob(pattern.removeprefix("${{ runner.temp }}/"))
                }

            matches = matched_files()
            for name in ("operations", "operation_state"):
                stderr = root / (name + ".stderr.txt")
                result = root / name / "results.json"
                self.assertIn(stderr, matches)
                self.assertIn(result, matches)
                self.assertIn("Traceback", stderr.read_text())
                self.assertIs(
                    json.loads(result.read_text())["execution_complete"], False
                )
                result.unlink()
            # Reusing an existing report directory fails before a receipt exists.
            with redirect_stderr(io.StringIO()):
                entry = qualifier.run_installed_suite(
                    sys.executable,
                    root,
                    qualifier.clean_environment(temp),
                    "operations",
                    "999.999.999",
                    "999.999.999",
                    mode=qualifier.STABLE_PUBLISHED,
                    wheel_source=qualifier.STABLE_PUBLISHED,
                )
            self.assertIn("did not write", entry["receipt_error"])
            self.assertIn(
                "FileExistsError", (root / "operations.stderr.txt").read_text()
            )
            self.assertEqual(
                matched_files(),
                {root / "operations.stderr.txt", root / "operation_state.stderr.txt"},
            )

    def test_worker_two_channel_bindings_and_idempotent_v6_stable_upgrades(self):
        onboarding_ts = (WORKER_DIR / "src/v6-onboarding.ts").read_text(
            encoding="utf-8"
        )
        self.assertIn('export const V6_ONBOARDING_TAG = "v6";', onboarding_ts)
        self.assertIn('export const V6_STABLE_TAG = "v6-stable";', onboarding_ts)
        self.assertIn(
            'export const V6_STABLE_CANARY_REPOSITORY = "malsabbagh/review-sensei-stable-canary";',
            onboarding_ts,
        )
        self.assertIn("export const V6_STABLE_CANARY_ID = 1492927857;", onboarding_ts)
        self.assertIn(
            "const STABLE_RELEASE_TAG = /^v(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)$/;",
            onboarding_ts,
        )
        self.assertIn('env.V6_WORKFLOW_TAG?.trim() === "v6"', onboarding_ts)
        self.assertIn(
            'claims.job_workflow_ref !== PUBLIC_REPOSITORY + "/" + V6_ONBOARDING_WORKFLOW + "@refs/tags/" + channel',
            onboarding_ts,
        )

        # Managed CLI upgrade v5 -> v6-stable preserves disabled controls and is idempotent.
        v5_caller = V5_EXAMPLE.read_bytes()
        bare_v6 = (ROOT / CALLER_PATH).read_text(encoding="utf-8")
        expected_stable = bare_v6.replace(
            "review-sensei-v6.yml@v6\n", "review-sensei-v6.yml@v6-stable\n", 1
        ).encode("utf-8")
        disabled_policy = (
            b"schema: 1\ngithub:\n  writes: false\n  automatic_reviews: false\n"
        )

        work = Path(self.sandbox.enter_context(tempfile.TemporaryDirectory()))
        caller = work / CALLER_PATH
        caller.parent.mkdir(parents=True)
        caller.write_bytes(v5_caller)
        policy = work / ".reviewsensei.yml"
        policy.write_bytes(disabled_policy)

        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli(
                [
                    "setup",
                    "--context-root",
                    str(work),
                    "--public-workflow-tag",
                    "v6-stable",
                    "--migrate",
                    "--write",
                    "--json",
                ]
            )
        self.assertEqual(rc, 0)
        first = json.loads(out.getvalue())
        self.assertTrue(first["written"])
        self.assertEqual(caller.read_bytes(), expected_stable)
        self.assertEqual(policy.read_bytes(), disabled_policy)

        # Re-running with v6-stable, v6, or default (v5) must make zero writes.
        with (
            patch.object(
                Path, "write_bytes", side_effect=AssertionError("unexpected rewrite")
            ),
            patch.object(
                Path, "write_text", side_effect=AssertionError("unexpected rewrite")
            ),
        ):
            for tag_args in (
                ["--public-workflow-tag", "v6-stable"],
                ["--public-workflow-tag", "v6"],
                [],
            ):
                repeat_out = io.StringIO()
                with redirect_stdout(repeat_out):
                    rc2 = cli(
                        [
                            "setup",
                            "--context-root",
                            str(work),
                            *tag_args,
                            "--migrate",
                            "--write",
                            "--json",
                        ]
                    )
                self.assertEqual(rc2, 0)
                payload = json.loads(repeat_out.getvalue())
                self.assertFalse(payload["written"])
                self.assertEqual(payload["diff"], "")
                self.assertTrue(payload["drift"]["is_current"])
                self.assertEqual(payload["drift"]["target_contract_version"], "v6")

        # Existing @v6 caller is never silently switched to @v6-stable.
        caller.write_text(bare_v6, encoding="utf-8", newline="\n")
        with (
            patch.object(
                Path, "write_bytes", side_effect=AssertionError("unexpected rewrite")
            ),
            patch.object(
                Path, "write_text", side_effect=AssertionError("unexpected rewrite")
            ),
        ):
            cross_out = io.StringIO()
            with redirect_stdout(cross_out):
                rc3 = cli(
                    [
                        "setup",
                        "--context-root",
                        str(work),
                        "--public-workflow-tag",
                        "v6-stable",
                        "--migrate",
                        "--write",
                        "--json",
                    ]
                )
            self.assertEqual(rc3, 0)
            cross = json.loads(cross_out.getvalue())
            self.assertFalse(cross["written"])
            self.assertEqual(cross["diff"], "")
            self.assertEqual(caller.read_text(encoding="utf-8"), bare_v6)


if __name__ == "__main__":
    unittest.main()
