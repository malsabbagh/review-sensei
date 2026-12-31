"""End-to-end integration tests for Wave 2B (Gaps #2, #3, and #9)."""

from __future__ import annotations

import copy
import difflib
import hashlib
import io
import json
import os
import tempfile
import unittest
import urllib.parse
from collections.abc import Callable, Mapping
from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch

from review_sensei_github import v6_pilot_runner
from review_sensei_github.cli import main as github_cli
from review_sensei_github.errors import GitHubResponseTooLargeError
from review_sensei_github.http import GitHubHttp
from review_sensei_github.v6_coordinator_client import V6CoordinatorClient
from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_finding_history import (
    PriorFinding,
    PriorFindingHistory,
    load_prior_finding_history,
)
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6FreshAnalysisError,
    V6PlannedBatch,
    _decision_whole_diff_paths,
    _load_trusted_configuration,
    _review_result_to_unresolved_payload,
    compute_trusted_policy_and_config_digests,
    execute_v6_batch,
    filtered_hosted_environ,
)
from review_sensei_github.v6_maintainer_commands import (
    V6MaintainerDisposition,
    V6MaintainerState,
    load_v6_maintainer_state,
)
from review_sensei_github.v6_pilot_runner import (
    V6PilotRunConfig,
    run_v6_pilot,
)
from review_sensei_github.v6_post_delivery import (
    _MAX_APPROVAL_INTENT_ID_BYTES,
    V6ApprovalWriter,
    _approval_intent_id,
    _approval_payload,
    _publish_eligible_approval,
    _ReviewEvidence,
    _superseded_root_digest,
    run_v6_post_delivery,
)
from review_sensei_github.v6_recovery_engine import (
    DEFAULT_MAX_NATIVE_REVIEW_BODY_BYTES,
    RecoveryCompleted,
    _effect_tag,
    _split_batch_plan_into_parts,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    MaintainerStateRecord,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_comment,
    format_v6_record_marker,
    parse_v6_record_marker,
    record_to_dict,
)
from review_sensei_github.v6_transport import (
    DEFAULT_APP_CHECKPOINT_RESERVE,
    DualCredentialGitHubClient,
)
from review_sensei_github.v6_workflow_event import (
    WorkflowOperation,
    resolve_workflow_event,
)

from review_sensei.bounded_evidence import evidence_manifest, partition_evidence
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.decision_provider import canonical
from review_sensei.decision_provider import digest as decision_digest
from review_sensei.diff import analyze_diff
from review_sensei.errors import ReviewInputError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ProviderResponse, ReviewComment, ReviewResult
from review_sensei.planning import plan_work
from review_sensei.presentation import assign_finding_identifiers
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.validation import DEFAULT_REVIEW_LIMITS
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    HEAD_A,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    WORKFLOW_SHA,
    _ScriptedTransport,
    _SimulatedCoordinatorStore,
    _SimulatedPRSurface,
)

BASE_SHA = "b" * 40


def _sample_decision_pass(
    *,
    comments: tuple[ReviewComment, ...],
    summary: str = "Summary",
    status: str = "incomplete",
    action: str = "human_review",
    calls: int = 1,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "policy_digest": "a" * 64,
        "input_sha256": decision_digest(
            {"summary": summary, "comments": [c.to_dict() for c in comments]}
        ),
        "inventory_sha256": decision_digest([c.to_dict() for c in comments]),
        "status": status,
        "provider": "cloud-ollama",
        "model": "clef",
        "models": [
            {
                "provider": "cloud-ollama",
                "requested_model": "clef",
                "actual_model": "clef",
                "actual_provider": None,
                "input_tokens": None,
                "output_tokens": None,
            }
        ],
        "candidates": [
            {
                "candidate_id": f"c{idx:04d}",
                "fingerprint": "b" * 64,
                "action": action,
                "status": "assessed",
                "assessments": {
                    "kind": (
                        "optional_improvement"
                        if action == "optional_suggestion"
                        else "behavioral_defect"
                    ),
                    "evidence": "supported",
                    "duplicate": "different_concern",
                    "next": ("continue" if action == "optional_suggestion" else action),
                },
                "suspected_duplicate": False,
                "verification": "not_requested",
            }
            for idx, _c in enumerate(comments)
        ],
        "calls": calls,
        "input_bytes": 128,
        "output_bytes": 64,
        "output_reserved": 0,
        "elapsed_ms": 10,
        "verification_called": False,
    }


class _Wave2BHarness(unittest.TestCase):
    """Shared offline PR + coordinator + workflow CLI harness for Wave 2B E2E tests."""

    def setUp(self) -> None:
        self.sandbox = ExitStack()
        self.addCleanup(self.sandbox.close)
        self.tmp = Path(self.sandbox.enter_context(tempfile.TemporaryDirectory()))
        self.slug = f"{OWNER}/{REPO}"
        self.repo_info = {
            "full_name": self.slug,
            "id": REPO_ID,
            "fork": False,
            "default_branch": "main",
        }
        self.pull = {
            "state": "open",
            "number": PR_NUMBER,
            "draft": False,
            "title": "Wave 2B integration change",
            "user": {"type": "User", "id": 42, "login": "maintainer"},
            "base": {"repo": self.repo_info, "sha": BASE_SHA, "ref": "main"},
            "head": {"repo": self.repo_info, "sha": HEAD_A, "ref": "feature"},
        }
        self.actor = {"type": "User", "id": 42, "login": "maintainer"}
        self.actor_permission = "write"
        self.files = [
            {
                "filename": "src/a.py",
                "patch": "@@ -1,2 +1,3 @@\n def check(data):\n+    if len(data) > MAX_SIZE: raise ValueError('too big')\n     return data\n",
            },
            {
                "filename": "src/b.py",
                "patch": "@@ -1,2 +1,3 @@\n def validate(token):\n+    if not token: raise ValueError('missing token')\n     return token\n",
            },
        ]
        self.reassessment_base = {
            "src/a.py": "def check(data):\n    return data\n",
            "src/b.py": "def validate(token):\n    return token\n",
        }
        self.reassessment_head = {
            "src/a.py": (
                "def check(data):\n    if len(data) > MAX_SIZE: raise ValueError('too big')\n"
                "    return data\n"
            ),
            "src/b.py": (
                "def validate(token):\n    if not token: raise ValueError('missing token')\n"
                "    return token\n"
            ),
        }
        self.reassessment_reads: list[tuple[str, str]] = []
        self.root_inline = {
            "id": 17,
            "updated_at": "2026-11-29T00:00:00Z",
            "created_at": "2026-11-29T00:00:00Z",
            "body": "Initial review comment",
            "user": self.actor,
            "author_association": "MEMBER",
            "issue_url": f"https://api.github.com/repos/{self.slug}/issues/{PR_NUMBER}",
            "pull_request_url": f"https://api.github.com/repos/{self.slug}/pulls/{PR_NUMBER}",
            "diff_hunk": "@@ -1,2 +1,3 @@\n+pass",
            "path": "src/a.py",
            "in_reply_to_id": None,
        }
        self.source_comment = {
            "id": 18,
            "updated_at": "2026-11-29T01:00:00Z",
            "created_at": "2026-11-29T01:00:00Z",
            "body": "@reviewsensei review status",
            "user": self.actor,
            "author_association": "OWNER",
            "issue_url": f"https://api.github.com/repos/{self.slug}/issues/{PR_NUMBER}",
            "pull_request_url": f"https://api.github.com/repos/{self.slug}/pulls/{PR_NUMBER}",
            "diff_hunk": "@@ -1,2 +1,3 @@\n+pass",
            "path": "src/a.py",
            "in_reply_to_id": 17,
        }
        self.pr = _SimulatedPRSurface(
            head_sha=HEAD_A, enable_v6_post_delivery_graphql=True
        )
        self._next_thread_index = 0
        self.now = 1_764_380_000.0
        self.store = _SimulatedCoordinatorStore(clock=lambda: self.now, pr=self.pr)
        self.coordinator = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "fixture",
            opener=self.store.opener,
            clock=lambda: self.now,
        )
        self.captured_configs: list[V6PilotRunConfig] = []
        self.invocations = 0
        self.broker_head_sha: str | None = None

        self.http = GitHubHttp(opener=Mock(side_effect=AssertionError("network")))
        self.http.request = Mock(side_effect=self._http_get)
        self.http.paginate = Mock(side_effect=self._http_paginate)

        self.provider = SimpleNamespace(
            name="fixture",
            model="fixture",
            complete=Mock(
                return_value=ProviderResponse(
                    text='{"body":"Acknowledged.","resolve":false}',
                    provider="fixture",
                )
            ),
        )
        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_workflow_event.workflow_reader",
                return_value=self.http,
            )
        )
        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_pilot_runner.V6CoordinatorClient",
                return_value=self.coordinator,
            )
        )

        def immutable_inputs(**_kwargs):
            from tests.github.test_v6_restartable_batching_and_delivery import (
                _DictGitTransport,
            )

            trees = {}
            blobs = {}
            for ref, files in (
                (self.pull["base"]["sha"], self.reassessment_base),
                (self.pull["head"]["sha"], self.reassessment_head),
            ):
                entries = []
                for path, content in files.items():
                    raw = content.encode()
                    blob = hashlib.sha1(
                        f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False
                    ).hexdigest()
                    blobs[blob] = raw
                    entries.append(
                        {"path": path, "type": "blob", "mode": "100644", "sha": blob}
                    )
                trees[ref, True] = {"truncated": False, "tree": entries}
            transport = _DictGitTransport(
                commits={},
                trees=trees,
                blobs=blobs,
                pr_base_sha=self.pull["base"]["sha"],
                pr_head_sha=self.pull["head"]["sha"],
                compare_handler=lambda *_: (
                    200,
                    {},
                    {
                        "merge_base_commit": {"sha": self.pull["base"]["sha"]},
                        "files": self.files,
                    },
                ),
            )
            transport.calls = self.reassessment_reads
            return transport

        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_pilot_runner.UrllibGitHubTransport",
                side_effect=immutable_inputs,
            )
        )

        def _run_pilot(cfg: V6PilotRunConfig, **kwargs: Any) -> Any:
            self.captured_configs.append(cfg)
            return run_v6_pilot(
                cfg,
                coordinator=self.coordinator,
                workflow_token_transport=_ScriptedTransport(self.pr.handle_wf),
                app_transport_factory=lambda _g: _ScriptedTransport(self.pr.handle_app),
                clock=lambda: self.now,
                sleeper=self._sleep,
                broker_fence_verifier=lambda _p: {
                    "repository_id": REPO_ID,
                    "pull_request": PR_NUMBER,
                    "pr_head_sha": self.broker_head_sha or self.pr.head_sha,
                    "pr_state": self.pr.pr_state,
                    "active_writer_epoch": self.store.lease_epoch,
                    "active_run_id": self.pr.run_id,
                    "active_run_attempt": self.pr.run_attempt,
                    "run_status": "in_progress",
                    "verified_by_broker": True,
                },
            )

        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_pilot_runner.run_v6_pilot",
                side_effect=_run_pilot,
            )
        )
        self.registry = self.sandbox.enter_context(
            patch("review_sensei_github.v6_workflow_event.default_registry")
        )
        self.registry.return_value.create.return_value = self.provider
        self.sandbox.enter_context(
            patch.dict(
                os.environ,
                {
                    "GITHUB_TOKEN": "fixture",
                    "GITHUB_ACTOR": "maintainer",
                    "GITHUB_TRIGGERING_ACTOR": "maintainer",
                    "GITHUB_ACTOR_ID": "42",
                    "GITHUB_REPOSITORY": self.slug,
                    "GITHUB_REPOSITORY_ID": str(REPO_ID),
                    "GITHUB_RUN_ID": "5002",
                    "GITHUB_RUN_ATTEMPT": "1",
                    "GITHUB_API_URL": "https://api.github.com",
                },
                clear=True,
            )
        )
        (self.tmp / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  reviews: auto-approve\n",
            encoding="utf-8",
        )

    def _sleep(self, _seconds: float) -> None:
        """Keep the base fixture clock fixed. Timed workflow tests override this hook."""

    def _http_get(
        self, method: str, path: str, *, token: str
    ) -> tuple[int, dict[str, Any]]:
        self.assertEqual(method, "GET")
        if path.endswith(f"/pulls/{PR_NUMBER}"):
            return 200, self.pull
        if path.endswith("/collaborators/maintainer/permission"):
            return 200, {"permission": self.actor_permission, "user": self.actor}
        if path.endswith(f"/comments/{self.source_comment['id']}"):
            return 200, self.source_comment
        if path.endswith(f"/comments/{self.root_inline['id']}"):
            return 200, self.root_inline
        for rc in self.pr.review_comments:
            if path.endswith(f"/comments/{rc['id']}"):
                return 200, rc
        for ic in self.pr.comments:
            if path.endswith(f"/comments/{ic['id']}"):
                return 200, ic
        if "/contents/" in path:
            return 404, {}
        self.fail(f"unexpected GET {path}")

    def _http_paginate(
        self, *, path: str, token: str, **kwargs: Any
    ) -> list[dict[str, Any]]:
        if path.endswith("/files"):
            return list(self.files)
        if path.endswith(f"/issues/{PR_NUMBER}/comments"):
            return list(self.pr.comments)
        if path.endswith(f"/pulls/{PR_NUMBER}/comments"):
            return [self.root_inline, self.source_comment, *self.pr.review_comments]
        if path.endswith(f"/pulls/{PR_NUMBER}/reviews"):
            return list(self.pr.reviews)
        self.fail(f"unexpected paginate {path}")

    def _event(self, kind: str) -> dict[str, Any]:
        ev: dict[str, Any] = {"repository": self.repo_info, "sender": self.actor}
        if kind == "workflow_dispatch":
            ev["inputs"] = {
                "operation": "review",
                "pull_request_number": str(PR_NUMBER),
                "review_remaining": "false",
            }
        elif kind == "issue_comment":
            ev.update(
                action="created",
                comment=self.source_comment,
                issue={"number": PR_NUMBER, "pull_request": {}},
            )
        elif kind == "pull_request_review_comment":
            ev.update(
                action="created",
                comment=self.source_comment,
                pull_request=self.pull,
            )
        else:
            ev.update(action="opened", pull_request=self.pull)
        return copy.deepcopy(ev)

    def _invoke_cli(
        self,
        kind: str,
        payload: dict[str, Any] | None = None,
        *,
        require_published_verdict: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        event_path = self.tmp / "event.json"
        event_path.write_text(
            json.dumps(payload if payload is not None else self._event(kind)),
            encoding="utf-8",
        )
        ref = (
            f"refs/pull/{PR_NUMBER}/merge"
            if kind in {"pull_request", "pull_request_review_comment"}
            else "refs/heads/main"
        )
        head = self.pull["head"]["sha"] if ref.endswith("/merge") else ""
        self.invocations += 1
        outcome_path = self.tmp / f"outcome-{self.invocations}.json"
        env = {
            "GITHUB_EVENT_NAME": kind,
            "GITHUB_EVENT_PATH": str(event_path),
            "GITHUB_REF": ref,
            "EVENT_KIND": kind,
            "PULL_REQUEST": str(PR_NUMBER),
            "HEAD_SHA": head,
            "REPOSITORY": self.slug,
            "REPOSITORY_ID": str(REPO_ID),
            "POLICY_ROOT": str(self.tmp),
        }
        stderr = io.StringIO()
        with (
            patch.dict(os.environ, env),
            redirect_stdout(io.StringIO()),
            redirect_stderr(stderr),
        ):
            rc = github_cli(
                [
                    "v6-run",
                    "--repository",
                    self.slug,
                    "--repository-id",
                    str(REPO_ID),
                    "--pull-request",
                    str(PR_NUMBER),
                    "--workflow-sha",
                    WORKFLOW_SHA,
                    "--event",
                    kind,
                    "--head-sha",
                    head,
                    "--analyze-fresh-pr",
                    *(
                        ["--require-published-verdict"]
                        if require_published_verdict
                        else []
                    ),
                    "--workflow-event-path",
                    str(event_path),
                    "--policy-root",
                    str(self.tmp),
                    "--outcome",
                    str(outcome_path),
                    "--step-summary-path",
                    str(self.tmp / "summary"),
                ]
            )
        if not outcome_path.exists():
            return rc, {"stderr": stderr.getvalue()}
        return rc, json.loads(outcome_path.read_text(encoding="utf-8"))

    def _interrupt_after_record(
        self,
        record_type: type[BatchDispatchRecord]
        | type[BatchOutputRecord]
        | type[UnresolvedResultRecord] = BatchOutputRecord,
    ) -> None:
        class InterruptedAfterOutput(BaseException):
            pass

        original = self.pr.handle_app

        def interrupt_after_output(call):
            response = original(call)
            body = (call.get("body") or {}).get("body", "")
            if call["method"] == "POST" and any(
                isinstance(rec, record_type) for rec in extract_v6_record_markers(body)
            ):
                raise InterruptedAfterOutput()
            return response

        with (
            patch.object(self.pr, "handle_app", side_effect=interrupt_after_output),
            self.assertRaises(InterruptedAfterOutput),
        ):
            self._invoke_cli("pull_request")
        self.assertFalse(self.pr.reviews)

    def _trusted_digests(self) -> tuple[str, str]:
        return compute_trusted_policy_and_config_digests(
            _load_trusted_configuration(self.tmp), environ=filtered_hosted_environ()
        )

    def _seed_review_envelope_and_thread(
        self,
        *,
        comments: tuple[ReviewComment, ...],
        review_status: str = "complete",
        legacy_inline: bool = False,
        inventory_sha256: str | None = None,
        include_binding: bool = True,
        legacy_batch_result: bool = False,
        legacy_review_summary: bool = False,
        write_result: Callable[[UnresolvedResultRecord], object] | None = None,
        review_head: str = HEAD_A,
        suffix: str | None = None,
        policy_digest: str | None = None,
        configuration_digest: str | None = None,
    ) -> list[str]:
        result = ReviewResult(
            summary="Review complete",
            comments=comments,
            provider="openai-compatible",
            model="gpt-4o-mini",
            review_status=review_status,
        )
        policy, configuration = self._trusted_digests()
        if policy_digest is not None:
            policy = policy_digest
        if configuration_digest is not None:
            configuration = configuration_digest
        payloads, digests = _review_result_to_unresolved_payload(
            result,
            diff_sha256="d" * 64,
            publication_scope=None
            if legacy_inline
            else (REPO_ID, PR_NUMBER, review_head, self.pull["base"]["sha"]),
            binding_metadata=(
                {
                    "base_sha": self.pull["base"]["sha"],
                    "policy_digest": policy,
                    "configuration_digest": configuration,
                    "inventory_sha256": inventory_sha256,
                }
                if include_binding
                else None
            ),
        )
        env = dict(payloads[0])
        if legacy_review_summary:
            env.pop("review_summary", None)
        if legacy_batch_result:
            env.pop("finding_classification")
        if inventory_sha256 is not None:
            env["inventory_sha256"] = inventory_sha256
        final_payloads = (env,)
        if suffix is None:
            suffix = "initial" if review_head == HEAD_A else review_head
        operation_id = f"op-{suffix}-review"
        rec = UnresolvedResultRecord(
            record_id=f"unresolved:{operation_id}",
            operation_id=operation_id,
            pr_head_sha=review_head,
            payload_sha256=canonical_sha256(final_payloads),
            findings_payload=final_payloads,
            required_evidence_digests=tuple(digests),
        )
        if write_result is None:
            self.pr.add_comment(format_v6_record_marker(rec), is_app=True)
        else:
            write_result(rec)
        tag = _effect_tag(rec.operation_id, rec.payload_sha256)
        native = self.pr.add_review(
            f"{env['review_body'].rstrip()}\n\n{tag}",
            commit_id=review_head,
            is_app=True,
            state="COMMENTED",
        )
        intent = WriteIntentRecord(
            record_id=f"intent:{suffix}",
            operation_id=rec.operation_id,
            writer_epoch=0,
            pr_head_sha=review_head,
            effect_kind="pr_review_publish",
            payload_sha256=rec.payload_sha256,
            target_digest=rec.payload_sha256,
            target_location=f"/repos/{self.slug}/pulls/{PR_NUMBER}/reviews",
        )
        receipt = CompletionReceiptRecord(
            record_id=f"receipt:{suffix}",
            operation_id=rec.operation_id,
            writer_epoch=0,
            github_effect_id=native["id"],
            payload_sha256=rec.payload_sha256,
            completed_at="2026-01-01T00:00:00Z",
        )
        for entry in (intent, receipt):
            self.pr.add_comment(format_v6_record_marker(entry), is_app=True)
        fps: list[str] = []
        published = iter(env["comments"])
        for c in comments:
            inst_fp = finding_instance_fingerprint(c)
            fps.append(inst_fp)
            if c.line is not None:
                thread_body = next(published)["body"]
                idx = self._next_thread_index
                self._next_thread_index += 1
                self.pr.review_threads.append(
                    {
                        "id": f"THREAD-{idx + 1}",
                        "isResolved": False,
                        "path": c.path,
                        "diffSide": c.side,
                        "originalLine": c.line,
                        "comments": {
                            "nodes": [
                                {
                                    "databaseId": 1000 + idx,
                                    "body": thread_body,
                                    "originalCommit": {"oid": review_head},
                                    "pullRequestReview": {
                                        "databaseId": native["id"],
                                        "commit": {"oid": review_head},
                                    },
                                    "author": {
                                        "login": "reviewsensei",
                                        "__typename": "Bot",
                                    },
                                }
                            ]
                        },
                    }
                )
        return fps


class V6DecisionWholeFileEvidenceTests(_Wave2BHarness):
    def _exercise_file_level_finding(
        self, *, line_bytes: int, split: bool, compare_diff: bool = False
    ) -> None:
        path = "src/split.py"
        old = ['first = ""\n', *[f"# filler {n}\n" for n in range(43)], 'last = ""\n']
        new = [
            'first = "START_MARKER' + "x" * line_bytes + '"\n',
            *old[1:-1],
            'last = "END_MARKER' + "y" * line_bytes + '"\n',
        ]
        self.reassessment_base = {"src/a.py": "a = 0\n", path: "".join(old)}
        self.reassessment_head = {"src/a.py": "a = 1\n", path: "".join(new)}
        patch_text = "".join(list(difflib.unified_diff(old, new))[2:])
        prefix_patch = "@@ -1 +1 @@\n-a = 0\n+a = 1\n"
        self.files = [
            {
                "filename": "src/a.py",
                "status": "modified",
                "patch": prefix_patch,
            },
            {"filename": path, "status": "modified", "patch": patch_text},
        ]
        (self.tmp / ".reviewsensei.yml").write_text(
            "schema: 1\n"
            "inference:\n"
            "  backend: cloud-ollama\n"
            "  model: fixture-review\n"
            "decision:\n"
            "  enabled: true\n"
            "  provider: cloud-ollama\n"
            "  model: clef\n"
            "  allow_remote: true\n"
            "  api_key_env: OLLAMA_API_KEY\n"
            "github:\n"
            "  writes: true\n"
            "  reviews: auto-approve\n"
            "advanced:\n"
            "  review_work:\n"
            "    mode: unified\n"
            f"    batch_prompt_bytes: {20000 if split else 24000}\n",
            encoding="utf-8",
        )
        primary = []
        decisions = []
        followups = []
        finding = {
            "path": path,
            "side": "FILE",
            "body": "The changed file opens a pair but lacks its matching end marker.",
            "severity": "high",
            "blocking": True,
        }

        def review(request, **kwargs):
            self.assertEqual(request.full_url, "https://ollama.com/api/generate")
            prompt = json.loads(request.data)["prompt"]
            if "Verify only these candidate IDs" in prompt:
                [packet] = json.loads(prompt)["candidates"]
                followups.append(packet)
                response = {
                    packet["candidate_id"]: {
                        "outcome": "supported",
                        "evidence_sha256": [e["sha256"] for e in packet["evidence"]],
                    },
                }
            else:
                start = '+first = "START_MARKER' in prompt
                end = '+last = "END_MARKER' in prompt
                primary.append((start, end))
                response = {
                    "summary": "Synthetic file-level finding",
                    "comments": [finding] if start else [],
                }
            return io.BytesIO(
                canonical(
                    {
                        "model": "fixture-review",
                        "done": True,
                        "done_reason": "stop",
                        "response": canonical(response),
                    }
                ).encode()
            )

        def decide(request, **kwargs):
            self.assertEqual(request.full_url, "https://ollama.com/v1/systemone")
            wire = json.loads(request.data)
            decisions.append(wire)
            picks = {
                "kind": "behavioral_defect",
                "evidence": "supported",
                "next": "verify_further",
                "duplicate": "different_concern",
            }
            answers = {}
            for name, query in wire["questions"].items():
                choice = picks[name.rsplit("_", 1)[1]]
                answers[name] = {
                    "type": "choice",
                    "choice": choice,
                    "confidence": 1.0,
                    "probabilities": {c: float(c == choice) for c in query["criteria"]},
                }
            return io.BytesIO(
                canonical(
                    {
                        "model": "clef",
                        "answers": answers,
                        "usage": {"input_tokens": 5, "output_tokens": 1},
                    }
                ).encode()
            )

        git = v6_pilot_runner.UrllibGitHubTransport(token="fixture")
        original_read = self.pr.handle_wf
        compare_text = (
            "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n"
            f"{prefix_patch}diff --git a/{path} b/{path}\n"
            f"--- a/{path}\n+++ b/{path}\n{patch_text}"
        )

        def workflow_read(call):
            if (
                compare_diff
                and "/compare/" in call["path"]
                and call["headers"].get("Accept") == "application/vnd.github.v3.diff"
            ):
                return 200, {}, compare_text
            if "/compare/" in call["path"] or "/git/" in call["path"]:
                return git.request(**call)
            return original_read(call)

        self.pr.handle_wf = workflow_read
        with (
            patch.dict(os.environ, {"OLLAMA_API_KEY": "fixture"}),
            patch(
                "review_sensei.providers.registry.OllamaProvider",
                partial(OllamaProvider, opener=review),
            ),
            patch(
                "review_sensei.providers.decision.build_opener",
                return_value=SimpleNamespace(open=decide),
            ),
        ):
            _, outcome = self._invoke_cli("pull_request")
        self.assertIsNone(outcome.get("approval_review_id"))
        results = [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, UnresolvedResultRecord)
            and record.pr_head_sha == HEAD_A
        ]
        self.assertEqual(
            len(results), 1, (outcome, primary, (self.tmp / "summary").read_text())
        )
        [result] = results
        [payload] = result.findings_payload
        self.assertTrue(payload["findings"][0]["blocking"])
        receipt = payload["decision_pass"]
        [candidate] = receipt["candidates"]
        if split:
            self.assertEqual(primary, [(True, False), (False, True)])
            [partial_batch] = [
                record
                for comment in self.pr.comments
                for record in extract_v6_record_markers(comment["body"])
                if isinstance(record, BatchOutputRecord)
                and record.decision_pass
                and record.decision_pass["status"] == "incomplete"
            ]
            self.assertEqual(
                partial_batch.decision_pass["unprocessed_reasons"],
                {"analysis_incomplete": 1},
            )
            self.assertEqual(len(decisions), 1)
            decision_state = decisions[0]["state"]
            decision_evidence = [
                e["text"] for e in decision_state["candidates"][0]["evidence"]
            ]
            self.assertEqual(len(decision_evidence), 2)
            self.assertEqual("".join(decision_evidence), patch_text)
            self.assertEqual(len(followups), 1)
            [followup] = followups
            texts = [e["text"] for e in followup["evidence"]]
            self.assertEqual(len(texts), 2)
            self.assertEqual("".join(texts), patch_text)
            self.assertEqual(receipt["status"], "complete")
            self.assertEqual(candidate["verification"], "supported")
        else:
            self.assertEqual(primary, [(True, True)])
            self.assertEqual(len(decisions), 1)
            [followup] = followups
            texts = [e["text"] for e in followup["evidence"]]
            self.assertEqual(len(texts), 2)
            self.assertEqual("".join(texts), patch_text)
            self.assertEqual(candidate["verification"], "supported")

    def test_split_file_refuses_a_file_level_verdict_on_one_hunk(self) -> None:
        self._exercise_file_level_finding(line_bytes=7_400, split=True)

    def test_whole_file_keeps_both_hunks_in_targeted_verification(self) -> None:
        self._exercise_file_level_finding(line_bytes=4_500, split=False)

    def test_later_compare_file_refuses_a_verdict_on_one_hunk(self) -> None:
        self._exercise_file_level_finding(
            line_bytes=7_400, split=True, compare_diff=True
        )

    def test_later_compare_file_keeps_both_hunks_in_targeted_verification(self) -> None:
        self._exercise_file_level_finding(
            line_bytes=4_500, split=False, compare_diff=True
        )
        [plan] = [
            record
            for comment in self.pr.comments
            for record in extract_v6_record_markers(comment["body"])
            if isinstance(record, BatchPlanRecord)
        ]
        # Existing plans bind the document-wide Compare ordinals for these exact files.
        self.assertEqual(
            plan.inventory_sha256,
            "08a08e9099d07ac14366f69d7ab17d0b4b2e6b9257546b6a2888c3f79fe2f96c",
        )

    def test_each_original_is_required_exactly_once_for_file_decisions(self) -> None:
        path = "src/later#h.py"
        first, second = (f"{path}#h{i}:1,1+1,1:original" for i in (1, 2))
        inventory = ({"path": path, "disposition": "text", "hunk_ids": ["legacy"]},)
        originals = {path: (first, second)}
        batch = V6PlannedBatch(
            batch_id="fixture",
            diff_text="",
            diff_sha256="",
            prompt_bytes=0,
            paths=(path,),
            primary_hunk_ids=(first, second),
            parent_hunk_ids=(first, second),
        )
        self.assertIsNone(_decision_whole_diff_paths(inventory, batch, originals))
        for primary in (
            (first,),
            (first, first),
            (first, first, second),
            (first, second + "#s0", second + "#s1"),
            (first, second, second + "#s0"),
            (second, first),
            (first, second.replace("original", "other")),
        ):
            with self.subTest(primary=primary):
                self.assertEqual(
                    _decision_whole_diff_paths(
                        inventory, replace(batch, primary_hunk_ids=primary), originals
                    ),
                    (),
                )


class V6Wave2BIntegrationTests(_Wave2BHarness):
    """End-to-end integration tests for Gaps #2, #3, and #9."""

    def test_mixed_placement_across_review_heads_keeps_distinct_thread_ids(
        self,
    ) -> None:
        file_finding = ReviewComment(
            "report.txt", None, "Name the report.", side="FILE"
        )
        inline = ReviewComment("report.txt", 2, "Include the units.")
        self._seed_review_envelope_and_thread(
            comments=(file_finding, inline), review_head="e" * 40
        )
        self._seed_review_envelope_and_thread(comments=(inline,))
        first, second = self.pr.review_threads
        self.assertEqual(
            first["comments"]["nodes"][0]["originalCommit"]["oid"], "e" * 40
        )
        self.assertEqual(
            second["comments"]["nodes"][0]["originalCommit"]["oid"], HEAD_A
        )
        self.assertNotEqual(first["id"], second["id"])
        self.assertNotEqual(
            first["comments"]["nodes"][0]["databaseId"],
            second["comments"]["nodes"][0]["databaseId"],
        )

    def _verify(self, source_id: int) -> tuple[int, dict[str, Any]]:
        self.source_comment.update(id=source_id, body="@reviewsensei verify")
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            side_effect=AssertionError("verify started fresh analysis"),
        ):
            return self._invoke_cli("issue_comment")

    def _verify_requires_original_receipted_inline(self, *, bare: bool) -> None:
        comment = ReviewComment(
            path="src/a.py",
            line=2,
            body="Consider a more specific name.",
            blocking=False,
        )
        self._seed_review_envelope_and_thread(comments=(comment,), legacy_inline=bare)
        thread = self.pr.review_threads[0]
        for source_id, (field, value) in enumerate(
            (("originalLine", 3), ("diffSide", "LEFT"), ("path", "src/b.py")), start=401
        ):
            with self.subTest(field=field), patch.dict(thread, {field: value}):
                rc, outcome = self._verify(source_id)
                self.assertEqual(rc, 0, outcome)
                self.assertEqual(outcome["check_conclusion"], "success")
                self.assertTrue(outcome["lease_released"])
                self.assertIn(
                    "approval_thread_classification_unverified",
                    outcome["post_delivery_diagnostics"],
                )
                self.assertIn(
                    "approval_thread_classification_unverified",
                    (self.tmp / "summary").read_text(encoding="utf-8"),
                )
                self.assertNotIn("approval_review_id", outcome)
                self.assertEqual(outcome["model_calls_started"], 0)
        if not bare:
            root = thread["comments"]["nodes"][0]
            for source_id, adjustment in enumerate(
                (
                    {
                        "pullRequestReview": {
                            "databaseId": 99999,
                            "commit": {"oid": HEAD_A},
                        }
                    },
                    {"body": "Changed note\n\n" + root["body"]},
                    {
                        "body": root["body"].replace(
                            f"repo={REPO_ID}", f"repo={REPO_ID + 1}"
                        )
                    },
                ),
                start=610,
            ):
                with self.subTest(source_id=source_id), patch.dict(root, adjustment):
                    rc, held = self._verify(source_id)
                    self.assertEqual(rc, 0, held)
                    self.assertIn(
                        "approval_thread_classification_unverified",
                        held["post_delivery_diagnostics"],
                    )
                    self.assertNotIn("approval_review_id", held)
            with patch.dict(root, {"author": None}):
                rc, held = self._verify(614)
                self.assertEqual(rc, 0, held)
                self.assertIn(
                    "approval_threads_unverified", held["post_delivery_diagnostics"]
                )
                self.assertNotIn("approval_review_id", held)
        rc, approved = self._verify(404)
        self.assertEqual(rc, 0, approved)
        self.assertEqual(approved["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(
            self._verify(405)[1]["approval_review_id"], approved["approval_review_id"]
        )
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )

    def test_verify_requires_original_receipted_inline_and_reports_the_gate(
        self,
    ) -> None:
        self._verify_requires_original_receipted_inline(bare=True)

    def test_verify_requires_original_receipted_anchor_for_scoped_advisory(
        self,
    ) -> None:
        self._verify_requires_original_receipted_inline(bare=False)

    def test_verify_missing_receipt_for_completed_analysis_stays_withheld(
        self,
    ) -> None:
        self._seed_review_envelope_and_thread(comments=())
        self.pr.comments = [
            c for c in self.pr.comments if "receipt:initial" not in c["body"]
        ]
        rc, outcome = self._verify(410)
        self.assertEqual(rc, 0, outcome)
        self.assertEqual(outcome["model_calls_started"], 0)
        self.assertNotEqual(outcome["check_conclusion"], "success")
        self.assertIn(
            "approval_review_receipt_unverified", outcome["post_delivery_diagnostics"]
        )
        self.assertIn(
            "approval_review_receipt_unverified",
            (self.tmp / "summary").read_text(encoding="utf-8"),
        )
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])

    def _append_partitioned_result(
        self,
        result: UnresolvedResultRecord,
        *,
        interleaved_plan: BatchPlanRecord | None = None,
    ) -> int:
        policy, configuration = self._trusted_digests()
        binding = {
            "repository": self.slug,
            "repository_id": REPO_ID,
            "pull_request": PR_NUMBER,
            "head_sha": result.pr_head_sha,
            "base_sha": BASE_SHA,
            "generation": 0,
            "policy_digest": policy,
            "configuration_digest": configuration,
            "producer": f"github-bot:{APP_ID}",
            "purpose": "evidence",
            "schema_version": "1.0",
        }
        document = {"findings_payload": record_to_dict(result)["findings_payload"]}
        parts = partition_evidence(document, binding=binding, item_count=1)
        self.assertEqual(len(parts), 1)
        part = ResultPartRecord(
            record_id=f"part:{result.operation_id}",
            operation_id=result.operation_id,
            pr_head_sha=result.pr_head_sha,
            payload_sha256=result.payload_sha256,
            part_index=0,
            part_count=1,
            part_sha256=canonical_sha256(parts[0]),
            part_payload=parts[0],
        )
        part_id = self.pr.add_comment(format_v6_record_marker(part))["id"]
        if interleaved_plan is not None:
            self.pr.add_comment(format_v6_record_marker(interleaved_plan))
        manifest = ResultManifestRecord(
            record_id=f"manifest:{result.operation_id}",
            operation_id=result.operation_id,
            pr_head_sha=result.pr_head_sha,
            payload_sha256=result.payload_sha256,
            required_evidence_digests=result.required_evidence_digests,
            part_record_ids=(part.record_id,),
            part_comment_ids=(part_id,),
            manifest=evidence_manifest(
                document,
                binding=binding,
                item_count=1,
                parts=parts,
                storage_ids=("part_000_fixture",),
            ),
        )
        self.pr.add_comment(format_v6_record_marker(manifest))
        return part_id

    def test_verify_reuses_complete_partitioned_result_without_a_batch_plan(
        self,
    ) -> None:
        self._seed_review_envelope_and_thread(comments=())
        (result,) = extract_v6_record_markers(self.pr.comments.pop(0)["body"])
        self.assertIsInstance(result, UnresolvedResultRecord)
        self._append_partitioned_result(result)
        rc, verified = self._verify(460)
        self.assertEqual(rc, 0, verified)
        self.assertEqual(verified["model_calls_started"], 0)
        self.assertEqual(verified["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )

    def _verify_large_review(self, *, legacy: bool, blocking: bool) -> None:
        details = "Example observed at the boundary. " * 340
        findings = (
            ReviewComment(
                "src/a.py", None, "Naming. " + details, blocking=False, side="FILE"
            ),
            ReviewComment(
                "src/b.py", None, "Clarity. " + details, blocking=False, side="FILE"
            ),
            ReviewComment(
                "src/b.py", 2, "Missing token check. " + details, blocking=blocking
            ),
        )

        def persist(result: UnresolvedResultRecord) -> None:
            envelope = result.findings_payload[0]
            if legacy:
                self.assertNotIn("review_summary", envelope)
            else:
                self.assertEqual(envelope["review_summary"], "Review complete")
            self.assertGreater(
                len(envelope["review_body"].encode("utf-8")),
                DEFAULT_REVIEW_LIMITS.max_summary_bytes,
            )
            self._append_partitioned_result(result)

        self._seed_review_envelope_and_thread(
            comments=findings,
            legacy_review_summary=legacy,
            write_result=persist,
        )
        self.assertLessEqual(
            len(self.pr.reviews[0]["body"].encode("utf-8")),
            DEFAULT_MAX_NATIVE_REVIEW_BODY_BYTES,
        )
        rc, verified = self._verify(461)
        self.assertEqual(rc, 0, verified)
        self.assertEqual(verified["model_calls_started"], 0)
        self.provider.complete.assert_not_called()
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        if blocking:
            self.assertEqual(verified["check_conclusion"], "failure", verified)
            self.assertIn("required_fixes_open", verified["post_delivery_diagnostics"])
            self.assertIn(
                "approval_blocking_thread_open", verified["post_delivery_diagnostics"]
            )
            self.assertNotIn("approval_review_id", verified)
            self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])
        else:
            self.assertEqual(verified["check_conclusion"], "success", verified)
            self.assertEqual(verified["approval_review_id"], self.pr.reviews[-1]["id"])
            self.assertEqual(
                [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
            )
            self.assertEqual(self.pr.reviews[-1]["commit_id"], HEAD_A)

    def test_verify_large_review_allows_approval(self) -> None:
        self._verify_large_review(legacy=False, blocking=False)

    def test_verify_large_legacy_review_allows_approval(self) -> None:
        self._verify_large_review(legacy=True, blocking=False)

    def test_verify_large_review_preserves_blocker(self) -> None:
        self._verify_large_review(legacy=False, blocking=True)

    def test_verify_large_legacy_review_preserves_blocker(self) -> None:
        self._verify_large_review(legacy=True, blocking=True)

    def test_status_counts_excluded_framed_manifests_once_without_changing_targets(
        self,
    ) -> None:
        current = ReviewComment("units.txt", 2, "Show the units.", blocking=True)
        excluded = ReviewComment("totals.txt", 3, "Show the totals.", blocking=True)
        self._seed_review_envelope_and_thread(comments=(current,))
        (result,) = extract_v6_record_markers(self.pr.comments.pop(0)["body"])
        self._append_partitioned_result(result)
        envelope = record_to_dict(result)["findings_payload"][0]
        envelope["findings"] = [excluded.to_dict()]
        damaged = replace(
            result,
            findings_payload=(envelope,),
            payload_sha256=canonical_sha256([envelope]),
            operation_id="damaged",
        )
        damaged_id = self._append_partitioned_result(damaged)
        part_comment = next(c for c in self.pr.comments if c["id"] == damaged_id)
        (part,) = extract_v6_record_markers(part_comment["body"])
        part_comment["body"] = format_v6_record_marker(
            replace(part, part_sha256="0" * 64)
        )
        missing_id = self._append_partitioned_result(
            replace(damaged, operation_id="missing")
        )
        self.pr.comments = [c for c in self.pr.comments if c["id"] != missing_id]
        warning = "Excluded 2 saved result manifests on this head because the saved parts could not be verified."
        self.source_comment.update(id=724, body="@reviewsensei review status")
        rc, status = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, status)
        status_body = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "<!-- reviewsensei:command-reply op=" in c["body"]
        )
        self.assertIn("Open blocking findings**: 1", status_body)
        self.assertIn(current.body, status_body)

        self.source_comment.update(
            id=725,
            body=f"@reviewsensei dismiss {finding_instance_fingerprint(excluded)} --reason Reviewed",
        )
        rc, missing = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, missing)
        self.assertEqual(missing["diagnostic"], "v6_disposition_target_not_found")
        latest_reply = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "<!-- reviewsensei:command-reply op=" in c["body"]
        )
        for reply in (status_body, latest_reply):
            self.assertEqual(reply.count(warning), 1)
            for detail in (
                excluded.path,
                excluded.body,
                damaged.payload_sha256,
                damaged.operation_id,
            ):
                self.assertNotIn(detail, reply)
        self.assertFalse(
            any(
                isinstance(r, MaintainerStateRecord)
                for c in self.pr.comments
                for r in extract_v6_record_markers(c["body"], strict=False)
            )
        )

    def test_verify_requires_original_classification_on_receipted_reviews(self) -> None:
        comment = ReviewComment(
            path="src/a.py",
            line=2,
            body="Fixture note",
            severity="low",
            effective_blocking=False,
        )
        plan = self._initial_review_plan()
        output = BatchOutputRecord(
            record_id="output:op-initial-review",
            operation_id=plan.operation_id,
            batch_id=plan.batches[0]["batch_id"],
            plan_sha256=canonical_sha256(record_to_dict(plan)),
            hunk_ids_reviewed=("h0",),
            summary="Reviewed",
            provider="fixture",
            findings=(comment.to_dict(),),
        )
        for record in (plan, output):
            self.pr.add_comment(format_v6_record_marker(record))
        self._seed_review_envelope_and_thread(
            comments=(comment,), legacy_batch_result=True
        )
        initial = list(self.pr.comments)
        (saved,) = extract_v6_record_markers(initial[2]["body"])
        self.assertIsInstance(saved, UnresolvedResultRecord)
        native_id = self.pr.reviews[0]["id"]
        for source_id, partitioned in ((491, False), (492, True)):
            with (
                self.subTest(partitioned=partitioned),
                patch.object(self.pr, "check_runs", []),
                patch.object(self.pr, "comments", list(initial)),
            ):
                if partitioned:
                    self.pr.comments.pop(2)
                    self._append_partitioned_result(saved)
                evidence = [c.copy() for c in self.pr.comments]
                rc, held = self._verify(source_id)
                self.assertEqual(rc, 0, held)
                self.assertEqual(
                    held["diagnostic"], "v6_batch_findings_unverified", held
                )
                self.assertEqual(held["model_calls_started"], 0)
                self.assertNotEqual(held["check_conclusion"], "success")
                self.assertNotIn("approval_review_id", held)
                self.assertEqual([r["id"] for r in self.pr.reviews], [native_id])
                for c in evidence:
                    self.assertIn(c, self.pr.comments)

    def _accept_saved_partial_coverage(self, *, classified: bool) -> None:
        plan = self._initial_review_plan()
        self.pr.add_comment(format_v6_record_marker(plan))
        inventory = plan.inventory_sha256
        note = ReviewComment(
            path="src/a.py", line=2, body="Fixture note", blocking=False
        )
        self._seed_review_envelope_and_thread(
            comments=(note,),
            review_status="partial",
            inventory_sha256=inventory,
            legacy_batch_result=not classified,
        )
        (saved,) = extract_v6_record_markers(self.pr.comments.pop(1)["body"])
        self.assertIsInstance(saved, UnresolvedResultRecord)
        self._append_partitioned_result(saved)
        evidence = copy.deepcopy(self.pr.comments)
        original_review = self.pr.reviews[0].copy()
        self.source_comment.update(
            id=493,
            body="@reviewsensei accept-coverage-uncertainty --reason binary asset",
        )
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            side_effect=AssertionError("coverage acceptance started fresh analysis"),
        ):
            rc, outcome = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, outcome)
        self.assertEqual(outcome["model_calls_started"], 0)
        state = load_v6_maintainer_state(self.pr.comments, head_sha=HEAD_A)
        self.assertTrue(state.is_coverage_accepted(HEAD_A, inventory_sha256=inventory))
        for record in evidence:
            self.assertIn(record, self.pr.comments)
        self.assertEqual(self.pr.reviews[0], original_review)
        if classified:
            self.assertEqual(outcome["check_conclusion"], "success")
            self.assertEqual(
                [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
            )
            self.assertEqual(outcome["approval_review_id"], self.pr.reviews[-1]["id"])
        else:
            self.assertEqual(outcome["diagnostic"], "v6_batch_findings_unverified")
            self.assertEqual(outcome["check_conclusion"], "action_required")
            self.assertNotIn("approval_review_id", outcome)
            self.assertEqual(self.pr.reviews, [original_review])

    def test_coverage_acceptance_holds_unclassified_saved_partial(self) -> None:
        self._accept_saved_partial_coverage(classified=False)

    def test_coverage_acceptance_qualifies_classified_saved_partial(self) -> None:
        self._accept_saved_partial_coverage(classified=True)

    def test_older_partial_requires_proof_to_classify_an_open_legacy_inline(
        self,
    ) -> None:
        note = ReviewComment(
            path="src/a.py", line=2, body="Earlier fixture note", blocking=False
        )
        self._seed_review_envelope_and_thread(
            comments=(note,),
            review_status="partial",
            legacy_batch_result=True,
            legacy_inline=True,
        )
        original_review = self.pr.reviews[0].copy()
        fresh = self._rescan_above_original_thread()
        self.assertIn(
            "approval_thread_classification_unverified",
            fresh["post_delivery_diagnostics"],
        )
        self.assertNotIn("approval_review_id", fresh)
        self.assertEqual(self.pr.reviews[0], original_review)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "COMMENTED"]
        )

    def _rescan_above_original_thread(
        self, context: V6FreshAnalysisContext | None = None
    ) -> dict[str, Any]:
        original_comments = copy.deepcopy(self.pr.comments)
        original = self.pr.reviews[0].copy()
        self.source_comment.update(id=494, body="@reviewsensei rescan")
        send = self.pr.handle_app

        def stamp_new_review(call):
            result = send(call)
            if (
                call["method"] == "POST"
                and call["path"].endswith("/reviews")
                and self.pr.reviews
                and "submitted_at" not in self.pr.reviews[-1]
            ):
                stamp = f"2026-12-15T00:00:0{len(self.pr.reviews) - 1}Z"
                self.pr.reviews[-1]["submitted_at"] = stamp
                if (
                    isinstance(result, tuple)
                    and len(result) == 3
                    and isinstance(result[2], dict)
                ):
                    result[2]["submitted_at"] = stamp
            return result

        with (
            patch.object(self.pr, "handle_app", side_effect=stamp_new_review),
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                return_value=context or self._fresh_context(),
            ),
        ):
            rc, fresh = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, fresh)
        self.assertEqual(
            (fresh["model_calls_started"], fresh["check_conclusion"]), (1, "success")
        )
        self.assertEqual(self.pr.reviews[0], original)
        for saved in original_comments:
            self.assertIn(saved, self.pr.comments)
        return fresh

    def _seed_original_finding(
        self,
        *,
        needs_human: bool = False,
        review_status: str = "partial",
        blocking: bool = True,
        policy_digest: str | None = None,
        configuration_digest: str | None = None,
    ) -> None:
        self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    path="src/a.py",
                    line=1,
                    side="RIGHT",
                    severity="high" if blocking else "low",
                    category="correctness",
                    body="Keep the original value.",
                    blocking=blocking,
                    effective_blocking=blocking,
                    needs_human=needs_human,
                ),
            ),
            review_status=review_status,
            policy_digest=policy_digest,
            configuration_digest=configuration_digest,
        )
        if self.pr.reviews and "submitted_at" not in self.pr.reviews[-1]:
            self.pr.reviews[-1]["submitted_at"] = "2026-12-15T00:00:00Z"
        policy, configuration = self._trusted_digests()
        base_sha = self.pull["base"]["sha"]
        self.pr.add_comment(
            format_v6_record_marker(
                BatchPlanRecord(
                    record_id="plan:op-initial-review",
                    operation_id="op-initial-review",
                    base_sha=base_sha,
                    merge_base_sha=base_sha,
                    pr_head_sha=HEAD_A,
                    inventory_sha256="c" * 64,
                    policy_digest=policy_digest or policy,
                    configuration_digest=configuration_digest or configuration,
                    max_provider_calls=2,
                    batches=(),
                    non_text_changes=(),
                )
            ),
            is_app=True,
        )

    def _approved_rescan_over_partial(
        self, *, rescan_base: str | None = None, blocking: bool = True
    ) -> None:
        self._seed_original_finding(blocking=blocking)
        if rescan_base is not None:
            # Retarget the live PR before constructing the second review.
            # Each publication keeps its own valid base and receipts.
            self.pull["base"]["sha"] = self.pr.base_sha = rescan_base
        fresh = self._rescan_above_original_thread()
        self.assertEqual(fresh["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self._stamp_review_order()

    def _stamp_review_order(self) -> None:
        # The synthetic API has no clock. Model the timestamps returned by
        # GitHub for the original review, subsequent review and approval.
        self.assertEqual(len(self.pr.reviews), 3)
        for index, row in enumerate(self.pr.reviews):
            row["submitted_at"] = f"2026-12-15T00:00:0{index}Z"

    def _successor_history(self, head: str) -> PriorFindingHistory:
        self.pull["head"]["sha"] = self.pr.head_sha = self.store.live_head_sha = head

        def read(call):
            if "/compare/" in call["path"]:
                return (
                    200,
                    {},
                    {
                        "status": "ahead",
                        "merge_base_commit": {
                            "sha": call["path"].split("/compare/")[1].split("...")[0]
                        },
                        "files": [
                            {
                                "filename": "src/b.py",
                                "status": "modified",
                                "patch": "@@ -1 +1 @@\n-old\n+new",
                            }
                        ],
                    },
                )
            return self.pr.handle_wf(call)

        return load_prior_finding_history(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            current_head_sha=head,
            workflow_token_transport=_ScriptedTransport(read),
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_user_id=self.pr.reviews[-1]["user"]["id"],
        )

    def _review_successor(
        self, head: str, history: PriorFindingHistory
    ) -> tuple[int, dict[str, Any]]:
        self.pr.run_id += 1
        event = self._event("pull_request")
        event["action"] = "synchronize"
        context = replace(
            self._fresh_context(),
            head_sha=head,
            repository_id=REPO_ID,
            prior_head_sha=history.prior_head_sha,
            prior_findings=history.prior_findings,
        )
        with (
            patch.dict(os.environ, {"GITHUB_RUN_ID": str(self.pr.run_id)}),
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                return_value=context,
            ),
        ):
            return self._invoke_cli(
                "pull_request", event, require_published_verdict=True
            )

    def test_approved_rescan_of_partial_review_stays_superseded_on_next_head(
        self,
    ) -> None:
        self._approved_rescan_over_partial()
        previous = copy.deepcopy(self.pr.reviews)
        head = "d" * 40
        history = self._successor_history(head)
        self.assertEqual(history.prior_head_sha, HEAD_A)
        self.assertEqual(history.prior_findings, ())
        rc, out = self._review_successor(head, history)
        self.assertEqual((rc, out["check_conclusion"]), (0, "success"), out)
        self.assertEqual(out["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(self.pr.reviews[-1]["commit_id"], head)
        self.assertEqual(self.pr.reviews[: len(previous)], previous)
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_historical_rescan_proofs_are_loaded_only_for_the_requested_head(
        self,
    ) -> None:
        self._approved_rescan_over_partial()
        original, rescan, _ = self.pr.reviews
        unrelated = [
            {**row, "id": row["id"] + 100_000, "commit_id": "e" * 40}
            for row in self.pr.reviews
        ]
        reviews = [*self.pr.reviews, *unrelated]

        def snapshot() -> _ReviewEvidence:
            return _ReviewEvidence(
                repository=f"{OWNER}/{REPO}",
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha="d" * 40,
                app_id=APP_ID,
                app_slug="reviewsensei[bot]",
                configured_bot_id=original["user"]["id"],
                fetch_comments=lambda: self.pr.comments,
                fetch_reviews=lambda: reviews,
            )

        evidence = snapshot()
        (instance,) = evidence.review_targets(original["id"]).instances
        with patch.object(
            evidence, "_proof_for_review", wraps=evidence._proof_for_review
        ) as proof:
            for _ in range(2):
                self.assertTrue(
                    evidence.superseded_partial(
                        original["id"], instance, thread_id="THREAD-1"
                    )
                )
            self.assertFalse(
                evidence.superseded_partial(
                    original["id"], instance, thread_id="THREAD-2"
                )
            )
        ids = [call.args[0] for call in proof.call_args_list]
        self.assertEqual(ids.count(rescan["id"]), 1)
        self.assertFalse(set(ids).intersection(row["id"] for row in unrelated))
        # Attribution and ID uniqueness still cover the entire snapshot.
        reviews.append(dict(unrelated[0]))
        self.assertFalse(
            snapshot().superseded_partial(
                original["id"], instance, thread_id="THREAD-1"
            )
        )

    def test_rescan_with_changed_policy_cannot_retire_partial_finding(self) -> None:
        self._assert_changed_binding_blocks_rescan(policy_digest="1" * 64)

    def test_rescan_with_changed_config_cannot_retire_partial_finding(self) -> None:
        self._assert_changed_binding_blocks_rescan(configuration_digest="2" * 64)

    def _assert_changed_binding_blocks_rescan(
        self,
        *,
        policy_digest: str | None = None,
        configuration_digest: str | None = None,
    ) -> None:
        self._seed_original_finding(
            review_status="partial",
            policy_digest=policy_digest,
            configuration_digest=configuration_digest,
        )
        fresh = self._rescan_above_original_thread()
        self.assertIn(
            "approval_blocking_thread_open", fresh["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", fresh)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "COMMENTED"]
        )
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_rescan_proof_requires_matching_policy_and_config_binding(self) -> None:
        other_policy = "1" * 64
        other_config = "2" * 64
        self._approved_rescan_over_partial()
        original, scan, _ = self.pr.reviews
        head = "d" * 40
        (origin_entry, origin_rec) = [
            (entry, record)
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, UnresolvedResultRecord)
            and record.pr_head_sha == HEAD_A
            and record.operation_id == "op-initial-review"
        ][0]
        base_sha = self.pull["base"]["sha"]
        policy, _ = self._trusted_digests()

        def assert_open() -> None:
            (old,) = self._successor_history(head).prior_findings
            self.assertEqual(old.thread_id, "THREAD-1")
            self.assertTrue(old.blocks_approval)

        original_digests = origin_rec.required_evidence_digests
        mutations = (
            (
                "different_policy",
                tuple(
                    f"v6:policy_digest:{other_policy}"
                    if d.startswith("v6:policy_digest:")
                    else d
                    for d in original_digests
                ),
            ),
            (
                "different_config",
                tuple(
                    f"v6:configuration_digest:{other_config}"
                    if d.startswith("v6:configuration_digest:")
                    else d
                    for d in original_digests
                ),
            ),
            (
                "missing_policy",
                tuple(
                    d for d in original_digests if not d.startswith("v6:policy_digest:")
                ),
            ),
            (
                "missing_config",
                tuple(
                    d
                    for d in original_digests
                    if not d.startswith("v6:configuration_digest:")
                ),
            ),
            (
                "conflicting_config",
                (*original_digests, f"v6:config:{other_config}"),
            ),
        )
        for label, mutated in mutations:
            new_rec = replace(origin_rec, required_evidence_digests=mutated)
            with (
                self.subTest(mutated=label),
                patch.dict(origin_entry, body=format_v6_record_marker(new_rec)),
            ):
                assert_open()
        # Confirm the unmutated baseline still passes.
        self.assertEqual(self._successor_history(head).prior_findings, ())

        # Replacing tags and plan together (or using a partless manifest) must
        # fail when the receipted review_binding disagrees.
        origin_plan_entry = next(
            entry
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, BatchPlanRecord)
            and record.operation_id == origin_rec.operation_id
        )
        without_plan = [row for row in self.pr.comments if row is not origin_plan_entry]
        _, current_config = self._trusted_digests()
        replacement_manifest = BatchPlanManifestRecord(
            record_id=f"plan-manifest:{origin_rec.operation_id}",
            operation_id=origin_rec.operation_id,
            base_sha=base_sha,
            merge_base_sha=base_sha,
            pr_head_sha=HEAD_A,
            inventory_sha256="c" * 64,
            policy_digest=other_policy,
            configuration_digest=current_config,
            max_provider_calls=2,
            plan_sha256="f" * 64,
            total_parts=1,
            part_record_ids=("plan-part:0",),
            part_sha256s=("e" * 64,),
            batch_count=0,
        )
        replaced_digests = tuple(
            f"v6:policy_digest:{other_policy}"
            if d.startswith("v6:policy_digest:")
            else d
            for d in original_digests
        )
        with (
            patch.dict(
                origin_entry,
                body=format_v6_record_marker(
                    replace(origin_rec, required_evidence_digests=replaced_digests)
                ),
            ),
            patch.object(
                self.pr,
                "comments",
                [
                    *without_plan,
                    {
                        "id": 999996,
                        "user": dict(original["user"]),
                        "performed_via_github_app": {"id": APP_ID},
                        "body": format_v6_record_marker(replacement_manifest),
                    },
                ],
            ),
        ):
            assert_open()

        # Removing the origin's BatchPlanRecord while keeping the receipted
        # review_binding still passes (the receipt authenticates the binding).
        with patch.object(self.pr, "comments", without_plan):
            self.assertEqual(self._successor_history(head).prior_findings, ())

        # Stripping review_binding from the envelope (even with matching tags,
        # plan, and a matching receipt digest) must withhold supersession.
        unbound_env = {
            k: v
            for k, v in origin_rec.findings_payload[0].items()
            if k != "review_binding"
        }
        unbound_payload = (unbound_env,)
        unbound_sha = canonical_sha256(unbound_payload)
        unbound_rec = replace(
            origin_rec,
            payload_sha256=unbound_sha,
            findings_payload=unbound_payload,
        )
        (origin_intent_entry, origin_intent) = [
            (entry, record)
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, WriteIntentRecord)
            and record.operation_id == origin_rec.operation_id
        ][0]
        (origin_receipt_entry, origin_receipt) = [
            (entry, record)
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.github_effect_id == original["id"]
        ][0]
        old_tag = _effect_tag(origin_rec.operation_id, origin_rec.payload_sha256)
        new_tag = _effect_tag(origin_rec.operation_id, unbound_sha)
        with (
            patch.dict(origin_entry, body=format_v6_record_marker(unbound_rec)),
            patch.dict(
                origin_intent_entry,
                body=format_v6_record_marker(
                    replace(origin_intent, payload_sha256=unbound_sha)
                ),
            ),
            patch.dict(
                origin_receipt_entry,
                body=format_v6_record_marker(
                    replace(origin_receipt, payload_sha256=unbound_sha)
                ),
            ),
            patch.dict(
                original,
                body=original["body"].replace(old_tag, new_tag),
            ),
        ):
            assert_open()
            history = self._successor_history(head)
            rc, out = self._review_successor(head, replace(history, prior_findings=()))
            self.assertNotEqual(rc, 0)
            self.assertIn(
                "approval_blocking_thread_open", out["post_delivery_diagnostics"]
            )
            self.assertNotIn("approval_review_id", out)

        # Editing a mismatched policy/config tag to match the rescan without
        # rewriting the original receipt or plan must stay blocked.
        mismatched_plan = BatchPlanRecord(
            record_id="plan:op-initial-review",
            operation_id=origin_rec.operation_id,
            base_sha=base_sha,
            merge_base_sha=base_sha,
            pr_head_sha=HEAD_A,
            inventory_sha256="c" * 64,
            policy_digest=other_policy,
            configuration_digest=current_config,
            max_provider_calls=2,
            batches=(),
            non_text_changes=(),
        )
        (origin_receipt_before,) = [
            record
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.github_effect_id == original["id"]
        ]
        with patch.dict(
            origin_plan_entry, body=format_v6_record_marker(mismatched_plan)
        ):
            assert_open()
            history = self._successor_history(head)
            rc, out = self._review_successor(head, replace(history, prior_findings=()))
            self.assertNotEqual(rc, 0)
            self.assertIn(
                "approval_blocking_thread_open", out["post_delivery_diagnostics"]
            )
            self.assertNotIn("approval_review_id", out)
            (origin_receipt_after,) = [
                record
                for entry in self.pr.comments
                for record in extract_v6_record_markers(entry["body"])
                if isinstance(record, CompletionReceiptRecord)
                and record.github_effect_id == original["id"]
            ]
            self.assertEqual(origin_receipt_after, origin_receipt_before)

        # Missing configuration_digest must never be backfilled from a
        # same-operation BatchPlanRecord (whether on another head or the same head).
        missing_config = tuple(
            d for d in original_digests if not d.startswith("v6:configuration_digest:")
        )
        _, current_config = self._trusted_digests()
        for plan_label, plan_head in (("other_head", "e" * 40), ("same_head", HEAD_A)):
            borrowed_plan = BatchPlanRecord(
                record_id=f"plan:{origin_rec.operation_id}:{plan_label}",
                operation_id=origin_rec.operation_id,
                base_sha=base_sha,
                merge_base_sha=base_sha,
                pr_head_sha=plan_head,
                inventory_sha256="c" * 64,
                policy_digest=policy,
                configuration_digest=current_config,
                max_provider_calls=2,
                batches=(),
                non_text_changes=(),
            )
            with (
                self.subTest(backfill=plan_label),
                patch.dict(
                    origin_entry,
                    body=format_v6_record_marker(
                        replace(origin_rec, required_evidence_digests=missing_config)
                    ),
                ),
                patch.object(
                    self.pr,
                    "comments",
                    [
                        *self.pr.comments,
                        {
                            "id": 999998,
                            "user": dict(original["user"]),
                            "performed_via_github_app": {"id": APP_ID},
                            "body": format_v6_record_marker(borrowed_plan),
                        },
                    ],
                ),
            ):
                assert_open()
                history = self._successor_history(head)
                rc, out = self._review_successor(
                    head, replace(history, prior_findings=())
                )
                self.assertNotEqual(rc, 0)
                self.assertIn(
                    "approval_blocking_thread_open", out["post_delivery_diagnostics"]
                )
                self.assertNotIn("approval_review_id", out)

        # A same-operation BatchPlanRecord on another head also fails even when
        # all tags are present on the result record.
        mismatched_head_plan = BatchPlanRecord(
            record_id=f"plan:{origin_rec.operation_id}:wrong-head",
            operation_id=origin_rec.operation_id,
            base_sha=base_sha,
            merge_base_sha=base_sha,
            pr_head_sha="e" * 40,
            inventory_sha256="c" * 64,
            policy_digest=policy,
            configuration_digest=current_config,
            max_provider_calls=2,
            batches=(),
            non_text_changes=(),
        )
        with patch.object(
            self.pr,
            "comments",
            [
                *self.pr.comments,
                {
                    "id": 999997,
                    "user": dict(original["user"]),
                    "performed_via_github_app": {"id": APP_ID},
                    "body": format_v6_record_marker(mismatched_head_plan),
                },
            ],
        ):
            assert_open()

        # A conflicting BatchPlanRecord for the rescan also withholds reuse.
        scan_op = next(
            record.operation_id
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.github_effect_id == scan["id"]
        )
        conflicting_plan = BatchPlanRecord(
            record_id=f"plan:{scan_op}:conflict",
            operation_id=scan_op,
            base_sha=base_sha,
            merge_base_sha=base_sha,
            pr_head_sha=HEAD_A,
            inventory_sha256="c" * 64,
            policy_digest=policy,
            configuration_digest=other_config,
            max_provider_calls=2,
            batches=(),
            non_text_changes=(),
        )
        with patch.object(
            self.pr,
            "comments",
            [
                *self.pr.comments,
                {
                    "id": 999999,
                    "user": dict(original["user"]),
                    "performed_via_github_app": {"id": APP_ID},
                    "body": format_v6_record_marker(conflicting_plan),
                },
            ],
        ):
            assert_open()
            history = self._successor_history(head)
            rc, out = self._review_successor(head, replace(history, prior_findings=()))
            self.assertNotEqual(rc, 0)
            self.assertIn(
                "approval_blocking_thread_open", out["post_delivery_diagnostics"]
            )
            self.assertNotIn("approval_review_id", out)

    def test_same_head_rescan_on_another_base_cannot_retire_the_original(self) -> None:
        other_base = "c" * 40
        self.assertNotEqual(self.pull["base"]["sha"], other_base)
        self._seed_original_finding(blocking=True)
        self.pull["base"]["sha"] = self.pr.base_sha = other_base
        fresh = self._rescan_above_original_thread()
        self.assertIn(
            "approval_blocking_thread_open", fresh["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", fresh)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "COMMENTED"]
        )
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_complete_review_without_confirmed_rescan_keeps_partial_blocker_open(
        self,
    ) -> None:
        self._seed_original_finding(review_status="partial", blocking=True)
        # Ordinary pull_request run publishes a complete replacement review
        # with no confirmed rescan receipt; it must NOT skip the open partial blocker.
        rc, ordinary = self._run_workflow_verdict(self._fresh_context())
        self.assertNotEqual(rc, 0, ordinary)
        self.assertIn(
            "approval_blocking_thread_open", ordinary["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", ordinary)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "COMMENTED"]
        )
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_third_tied_or_unattributed_review_blocks_live_rescan_supersession(
        self,
    ) -> None:
        self._seed_original_finding(review_status="partial", blocking=True)
        original = self.pr.reviews[0]
        # Add a third App review whose commit_id is malformed/missing, then
        # test a third review on HEAD_A tied with the rescan's submission time.
        for label, extra in (
            (
                "unattributed",
                dict(
                    original,
                    id=original["id"] + 1,
                    commit_id="not-a-sha",
                    submitted_at="2026-12-15T00:00:00Z",
                ),
            ),
            (
                "tied_with_rescan",
                dict(
                    original,
                    id=original["id"] + 1,
                    commit_id=HEAD_A,
                    submitted_at="2026-12-15T00:00:02Z",
                ),
            ),
        ):
            with self.subTest(case=label):
                self.pr.reviews[:] = [original, extra]
                fresh = self._rescan_above_original_thread()
                self.assertIn(
                    "approval_blocking_thread_open", fresh["post_delivery_diagnostics"]
                )
                self.assertNotIn("approval_review_id", fresh)
                self.assertFalse(
                    any(r.get("state") == "APPROVED" for r in self.pr.reviews)
                )
                self.pr.reviews[:] = [original]
                self.pr.comments[:] = [
                    entry
                    for entry in self.pr.comments
                    if not any(
                        ":rescan:" in getattr(record, "operation_id", "")
                        for record in extract_v6_record_markers(entry["body"])
                    )
                ]

    def test_retry_with_existing_approval_rejects_newly_reopened_root(self) -> None:
        self._seed_original_finding(review_status="partial", blocking=True)
        self._approve_rescan_while_resolved()
        # Same writer and confirmed rescan on retry, but THREAD-1 was resolved
        # when the original approval was reserved and is now open.
        _, scan, approval = self.pr.reviews
        (scan_receipt,) = [
            record
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.github_effect_id == scan["id"]
        ]
        _, scan_intent = [
            (entry, record)
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, WriteIntentRecord)
            and record.operation_id == scan_receipt.operation_id
        ][0]
        original = self.pr.reviews[0]
        evidence = _ReviewEvidence(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            app_id=APP_ID,
            app_slug="reviewsensei[bot]",
            configured_bot_id=original["user"]["id"],
            fetch_comments=lambda: self.pr.comments,
            fetch_reviews=lambda: self.pr.reviews,
        )
        writer = V6ApprovalWriter(
            generation=scan_intent.generation or 1,
            writer_epoch=scan_intent.writer_epoch,
            before_write=lambda *_: self.fail("must not write new intent or approval"),
        )
        prepared = SimpleNamespace(
            has_envelope=True,
            result=ReviewResult(
                summary="Clean rescan",
                comments=(),
                provider="fixture",
                model="fixture",
                review_status="complete",
            ),
            targets=evidence.review_targets(scan["id"]),
            inventory_sha256="c" * 64,
            carried_instances=frozenset(),
            cleared_fresh_instances=frozenset(),
            cleared_fresh_review_id=None,
            cf_blocking=False,
            cf_needs_human=False,
        )
        from review_sensei_github.v6_post_delivery import _maybe_publish_approval

        approval_id, diagnostics = _maybe_publish_approval(
            dual_client=DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(self.pr.handle_wf),
                broker_app_transport=_ScriptedTransport(self.pr.handle_app),
            ),
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            prepared=prepared,
            maintainer_state=V6MaintainerState(),
            expected_app_id=APP_ID,
            expected_bot_login="reviewsensei[bot]",
            now_epoch=None,
            writer=writer,
            evidence=evidence,
            confirmed_rescan=scan_receipt,
        )
        self.assertIsNone(approval_id)
        self.assertIn("approval_blocking_thread_open", diagnostics)
        self.assertEqual(approval["state"], "APPROVED")
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_rescan_with_tied_or_missing_submission_order_keeps_blocker_open(
        self,
    ) -> None:
        self._seed_original_finding(review_status="partial", blocking=True)
        send = self.pr.handle_app

        def tie_timestamps(call):
            result = send(call)
            if call["method"] == "POST" and call["path"].endswith("/reviews"):
                stamp = self.pr.reviews[0]["submitted_at"]
                self.pr.reviews[-1]["submitted_at"] = stamp
                if (
                    isinstance(result, tuple)
                    and len(result) == 3
                    and isinstance(result[2], dict)
                ):
                    result[2]["submitted_at"] = stamp
            return result

        with (
            patch.object(self.pr, "handle_app", side_effect=tie_timestamps),
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                return_value=self._fresh_context(),
            ),
        ):
            self.source_comment.update(id=494, body="@reviewsensei rescan")
            rc, fresh = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, fresh)
        self.assertIn(
            "approval_blocking_thread_open", fresh["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", fresh)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "COMMENTED"]
        )
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_mismatched_approval_receipt_payload_rejects_same_head_rescan_root(
        self,
    ) -> None:
        self._approved_rescan_over_partial()
        original, _, approval = self.pr.reviews
        (receipt_entry, receipt) = [
            (entry, record)
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.github_effect_id == approval["id"]
        ][0]
        evidence = _ReviewEvidence(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            app_id=APP_ID,
            app_slug="reviewsensei[bot]",
            configured_bot_id=original["user"]["id"],
            fetch_comments=lambda: self.pr.comments,
            fetch_reviews=lambda: self.pr.reviews,
        )
        (instance,) = evidence.review_targets(original["id"]).instances
        self.assertTrue(
            evidence.has_authenticated_same_head_rescan_root(
                original["id"], instance, thread_id="THREAD-1"
            )
        )
        with patch.dict(
            receipt_entry,
            body=format_v6_record_marker(replace(receipt, payload_sha256="0" * 64)),
        ):
            tampered = _ReviewEvidence(
                repository=f"{OWNER}/{REPO}",
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                app_id=APP_ID,
                app_slug="reviewsensei[bot]",
                configured_bot_id=original["user"]["id"],
                fetch_comments=lambda: self.pr.comments,
                fetch_reviews=lambda: self.pr.reviews,
            )
            self.assertFalse(
                tampered.has_authenticated_same_head_rescan_root(
                    original["id"], instance, thread_id="THREAD-1"
                )
            )

    def test_different_writer_owner_cannot_mint_linked_rescan_approval(self) -> None:
        self._seed_original_finding(review_status="partial", blocking=True)
        fresh = self._rescan_above_original_thread()
        self.assertEqual(fresh["approval_review_id"], self.pr.reviews[-1]["id"])
        # Remove the approval review/intent/receipt so only the prior writer's
        # confirmed rescan remains, then try to mint an approval under a new writer.
        scan = self.pr.reviews[1]
        self.pr.reviews[:] = self.pr.reviews[:2]
        self.pr.comments[:] = [
            entry
            for entry in self.pr.comments
            if not any(
                getattr(record, "operation_id", "").endswith(":approval")
                for record in extract_v6_record_markers(entry["body"])
            )
        ]
        (scan_receipt,) = [
            record
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.github_effect_id == scan["id"]
        ]
        original = self.pr.reviews[0]
        evidence = _ReviewEvidence(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            app_id=APP_ID,
            app_slug="reviewsensei[bot]",
            configured_bot_id=original["user"]["id"],
            fetch_comments=lambda: self.pr.comments,
            fetch_reviews=lambda: self.pr.reviews,
        )
        (instance,) = evidence.review_targets(original["id"]).instances
        root_digest = _superseded_root_digest(original["id"], instance, "THREAD-1")
        new_writer = V6ApprovalWriter(
            generation=99,
            writer_epoch=99,
            before_write=lambda *_: self.fail("must not write under mismatched writer"),
        )
        approval_id, diagnostics = _publish_eligible_approval(
            dual_client=DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(self.pr.handle_wf),
                broker_app_transport=_ScriptedTransport(self.pr.handle_app),
            ),
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login="reviewsensei[bot]",
            expected_bot_user_id=original["user"]["id"],
            native_bot_user_id=original["user"]["id"],
            now_epoch=None,
            evidence=evidence,
            owned_reviews=evidence.owned_reviews,
            writer=new_writer,
            check_confirmed=True,
            confirmed_rescan=scan_receipt,
            superseded_roots=(root_digest,),
        )
        self.assertIsNone(approval_id)
        self.assertEqual(diagnostics, ("approval_rescan_owner_mismatch",))
        self.assertEqual(len(self.pr.reviews), 2)

    def test_verify_after_reopened_partial_blocker_without_root_proof_holds(
        self,
    ) -> None:
        self._seed_original_finding(review_status="partial", blocking=True)
        self._approve_rescan_while_resolved()
        original = self.pr.reviews[0]
        evidence = _ReviewEvidence(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            app_id=APP_ID,
            app_slug="reviewsensei[bot]",
            configured_bot_id=original["user"]["id"],
            fetch_comments=lambda: self.pr.comments,
            fetch_reviews=lambda: self.pr.reviews,
        )
        (instance,) = evidence.review_targets(original["id"]).instances
        self.assertFalse(
            evidence.has_authenticated_same_head_rescan_root(
                original["id"], instance, thread_id="THREAD-1"
            )
        )
        rc, verified = self._verify(495)
        self.assertEqual(rc, 0, verified)
        self.assertEqual(verified["model_calls_started"], 0)
        self.assertIn(
            "approval_blocking_thread_open", verified["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", verified)

    def test_competing_approval_blocks_same_head_rescan_replay(self) -> None:
        self._approved_rescan_over_partial()
        original, _, approval = self.pr.reviews
        evidence = _ReviewEvidence(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            app_id=APP_ID,
            app_slug="reviewsensei[bot]",
            configured_bot_id=original["user"]["id"],
            fetch_comments=lambda: self.pr.comments,
            fetch_reviews=lambda: self.pr.reviews,
        )
        (instance,) = evidence.review_targets(original["id"]).instances
        self.assertTrue(
            evidence.has_authenticated_same_head_rescan_root(
                original["id"], instance, thread_id="THREAD-1"
            )
        )
        for label, stamp in (
            ("tied", approval["submitted_at"]),
            ("later", "2026-12-15T00:00:05Z"),
        ):
            competing = dict(
                approval,
                id=approval["id"] + 1,
                body="Competing approval",
                submitted_at=stamp,
            )
            with (
                self.subTest(case=label),
                patch.object(self.pr, "reviews", [*self.pr.reviews, competing]),
            ):
                replayed = _ReviewEvidence(
                    repository=f"{OWNER}/{REPO}",
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    app_id=APP_ID,
                    app_slug="reviewsensei[bot]",
                    configured_bot_id=original["user"]["id"],
                    fetch_comments=lambda: self.pr.comments,
                    fetch_reviews=lambda: self.pr.reviews,
                )
                self.assertFalse(
                    replayed.has_authenticated_same_head_rescan_root(
                        original["id"], instance, thread_id="THREAD-1"
                    )
                )

    def test_authenticated_same_head_rescan_root_allows_verify_replay(self) -> None:
        self._approved_rescan_over_partial()
        original = self.pr.reviews[0]
        evidence = _ReviewEvidence(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            app_id=APP_ID,
            app_slug="reviewsensei[bot]",
            configured_bot_id=original["user"]["id"],
            fetch_comments=lambda: self.pr.comments,
            fetch_reviews=lambda: self.pr.reviews,
        )
        (instance,) = evidence.review_targets(original["id"]).instances
        self.assertTrue(
            evidence.has_authenticated_same_head_rescan_root(
                original["id"], instance, thread_id="THREAD-1"
            )
        )
        self.assertFalse(
            evidence.has_authenticated_same_head_rescan_root(
                original["id"], instance, thread_id="THREAD-OTHER"
            )
        )

    def test_non_clean_confirmed_rescan_cannot_skip_open_partial_blocker(self) -> None:
        self._seed_original_finding(review_status="partial", blocking=True)
        advisory = ReviewComment(
            path="src/a.py",
            line=1,
            side="RIGHT",
            severity="low",
            category="maintainability",
            body="Consider renaming this helper.",
            blocking=False,
            effective_blocking=False,
            needs_human=False,
        )
        context = self._fresh_context()
        context.service.review = Mock(
            return_value=ReviewResult(
                summary="Advisory found",
                comments=(advisory,),
                provider="fixture",
                model="fixture",
                review_status="complete",
            )
        )
        fresh = self._rescan_above_original_thread(context=context)
        self.assertIn(
            "approval_blocking_thread_open", fresh["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", fresh)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "COMMENTED"]
        )
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_ordinary_approval_cannot_retire_a_reopened_partial_finding(self) -> None:
        self._seed_original_finding()
        # Temporarily resolve the thread so the ordinary pull_request run
        # can publish a complete review and approval with genuine receipts.
        # Reopen it before either successor reader examines the evidence.
        with patch.dict(self.pr.review_threads[0], isResolved=True):
            rc, ordinary = self._run_workflow_verdict(self._fresh_context())
        self.assertEqual(rc, 0, ordinary)
        self.assertEqual(ordinary["check_conclusion"], "success")
        self.assertEqual(ordinary["approval_review_id"], self.pr.reviews[-1]["id"])
        self._stamp_review_order()
        self._assert_original_still_blocks_successor()

    def test_approved_rescan_cannot_retire_a_reopened_partial_blocker(self) -> None:
        self._seed_original_finding(review_status="partial")
        self._approve_rescan_while_resolved()
        _, intent = self._rescan_approval_intent()
        self.assertNotIn(":supersedes:", intent.record_id)
        self._assert_original_still_blocks_successor()

    def test_rewriting_approval_intent_id_cannot_claim_resolved_root_superseded(
        self,
    ) -> None:
        self._seed_original_finding(review_status="partial")
        self._approve_rescan_while_resolved()
        original, scan, approval = self.pr.reviews
        self.assertNotIn("rescan-supersession", approval["body"])
        intent_entry, intent = self._rescan_approval_intent()
        (scan_receipt,) = [
            record
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.github_effect_id == scan["id"]
        ]
        evidence = _ReviewEvidence(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha="d" * 40,
            app_id=APP_ID,
            app_slug="reviewsensei[bot]",
            configured_bot_id=original["user"]["id"],
            fetch_comments=lambda: self.pr.comments,
            fetch_reviews=lambda: self.pr.reviews,
        )
        (instance,) = evidence.review_targets(original["id"]).instances
        root_digest = _superseded_root_digest(original["id"], instance, "THREAD-1")
        forged_id = (
            f"intent:{intent.operation_id}:{intent.writer_epoch}:rescan:"
            f"{canonical_sha256(record_to_dict(scan_receipt))}:supersedes:{root_digest}"
        )
        with patch.dict(
            intent_entry,
            body=format_v6_record_marker(replace(intent, record_id=forged_id)),
        ):
            self._assert_original_still_blocks_successor()

    def test_approved_rescan_cannot_retire_an_open_human_decision(self) -> None:
        self._seed_original_finding(needs_human=True)
        self._approve_rescan_while_resolved()
        self._assert_original_still_blocks_successor(needs_human=True)

    def test_approved_rescan_cannot_retire_a_complete_review_blocker(self) -> None:
        self._seed_original_finding(review_status="complete")
        self._approve_rescan_while_resolved()
        self._assert_original_still_blocks_successor()

    def _approve_rescan_while_resolved(self) -> None:
        # The original thread was resolved when the full rescan earned
        # approval, then reopened before the successor head arrived.
        with patch.dict(self.pr.review_threads[0], isResolved=True):
            fresh = self._rescan_above_original_thread()
        self.assertEqual(fresh["approval_review_id"], self.pr.reviews[-1]["id"])
        self._stamp_review_order()

    def _assert_original_still_blocks_successor(
        self, *, needs_human: bool = False
    ) -> None:
        self.assertEqual(
            [(r["state"], r["commit_id"]) for r in self.pr.reviews],
            [("COMMENTED", HEAD_A), ("COMMENTED", HEAD_A), ("APPROVED", HEAD_A)],
        )
        head = "d" * 40
        history = self._successor_history(head)
        (old,) = history.prior_findings
        self.assertEqual(old.thread_id, "THREAD-1")
        self.assertTrue(old.blocks_approval)
        self.assertEqual(old.needs_human, needs_human)
        # Independently exercise delivery even if analysis omitted the thread.
        rc, out = self._review_successor(head, replace(history, prior_findings=()))
        self.assertNotEqual(rc, 0)
        self.assertIn("approval_blocking_thread_open", out["post_delivery_diagnostics"])
        self.assertNotIn("approval_review_id", out)
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertFalse(
            any(
                review.get("state") == "APPROVED" and review.get("commit_id") == head
                for review in self.pr.reviews
            )
        )

    def test_same_second_approval_requires_the_exact_confirmed_rescan(self) -> None:
        self._approved_rescan_over_partial()
        original, scan, approval = self.pr.reviews
        scan["submitted_at"] = approval["submitted_at"]
        # Neither API order nor review IDs establish a happens-before edge.
        self.pr.reviews[:] = [approval, original, scan]
        head = "d" * 40
        history = self._successor_history(head)
        self.assertEqual(history.prior_findings, ())
        row, intent = self._rescan_approval_intent()
        (confirmed,) = [
            record
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.github_effect_id == scan["id"]
        ]
        old_id = f"intent:{intent.operation_id}:{intent.writer_epoch}"
        linked_id = old_id + ":rescan:" + canonical_sha256(record_to_dict(confirmed))
        evidence = _ReviewEvidence(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=head,
            app_id=APP_ID,
            app_slug="reviewsensei[bot]",
            configured_bot_id=original["user"]["id"],
            fetch_comments=lambda: self.pr.comments,
            fetch_reviews=lambda: self.pr.reviews,
        )
        (instance,) = evidence.review_targets(original["id"]).instances
        root_digest = _superseded_root_digest(original["id"], instance, "THREAD-1")
        self.assertEqual(
            intent.record_id,
            f"{linked_id}:supersedes:{root_digest}",
        )
        for other in (
            old_id,
            linked_id,
            f"{old_id}:rescan:{'0' * 64}:supersedes:{root_digest}",
            f"{linked_id}:supersedes:{'0' * 64}",
            f"{linked_id}:supersedes:{root_digest},{root_digest}",
            f"{linked_id}:supersedes:not-a-digest",
        ):
            with (
                self.subTest(link=other),
                patch.dict(
                    row, body=format_v6_record_marker(replace(intent, record_id=other))
                ),
            ):
                (prior,) = self._successor_history(head).prior_findings
                self.assertTrue(prior.blocks_approval)
                self.assertEqual(prior.thread_id, "THREAD-1")
        # A third submission at that timestamp is ambiguous even with the link.
        with patch.dict(original, submitted_at=approval["submitted_at"]):
            self.assertTrue(self._successor_history(head).prior_findings)
        rc, out = self._review_successor(head, history)
        self.assertEqual((rc, out["check_conclusion"]), (0, "success"), out)
        self.assertEqual(out["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(self.pr.reviews[-1]["commit_id"], head)

    def test_lost_linked_approval_recovers_without_reposting_at_tied_time(self) -> None:
        self._seed_original_finding()
        self.source_comment.update(id=494, body="@reviewsensei rescan")
        send = self.pr.handle_app
        approvals = []

        def lose_after_storage(call):
            result = send(call)
            if (
                call["method"] == "POST"
                and call["path"].endswith("/reviews")
                and self.pr.reviews
                and "submitted_at" not in self.pr.reviews[-1]
            ):
                stamp = f"2026-12-15T00:00:0{len(self.pr.reviews) - 1}Z"
                self.pr.reviews[-1]["submitted_at"] = stamp
                if (
                    isinstance(result, tuple)
                    and len(result) == 3
                    and isinstance(result[2], dict)
                ):
                    result[2]["submitted_at"] = stamp
            if (call.get("body") or {}).get("event") == "APPROVE":
                approvals.append(self.pr.reviews[-1]["id"])
                raise TimeoutError("approval response unavailable")
            if approvals and call["method"] == "GET" and "/reviews/" in call["path"]:
                raise TimeoutError("initial readback unavailable")
            return result

        with (
            patch.object(self.pr, "handle_app", side_effect=lose_after_storage),
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                return_value=self._fresh_context(),
            ),
        ):
            rc, held = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 1, held)
        self.assertFalse(held["lease_released"])
        self.assertIn(
            "approval_write_outcome_unverified", held["post_delivery_diagnostics"]
        )
        self._stamp_review_order()
        _, scan, approval = self.pr.reviews
        scan["submitted_at"] = approval["submitted_at"]
        self.assertEqual(approvals, [approval["id"]])
        _, intent = self._rescan_approval_intent()

        def receipts_for(effect_id):
            return [
                record
                for row in self.pr.comments
                for record in extract_v6_record_markers(row["body"])
                if isinstance(record, CompletionReceiptRecord)
                and record.github_effect_id == effect_id
            ]

        (confirmed,) = receipts_for(scan["id"])
        original = self.pr.reviews[0]
        evidence = _ReviewEvidence(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha="d" * 40,
            app_id=APP_ID,
            app_slug="reviewsensei[bot]",
            configured_bot_id=original["user"]["id"],
            fetch_comments=lambda: self.pr.comments,
            fetch_reviews=lambda: self.pr.reviews,
        )
        (instance,) = evidence.review_targets(original["id"]).instances
        root_digest = _superseded_root_digest(original["id"], instance, "THREAD-1")
        self.assertEqual(
            intent.record_id,
            f"intent:{intent.operation_id}:{intent.writer_epoch}:rescan:"
            + canonical_sha256(record_to_dict(confirmed))
            + f":supersedes:{root_digest}",
        )
        self.assertEqual(receipts_for(approval["id"]), [])
        with patch.object(self.pr, "handle_app", wraps=send) as recovery:
            rc, recovered = self._verify(495)
        self.assertEqual(rc, 0, recovered)
        self.assertTrue(recovered["lease_released"])
        self.assertEqual(recovered["model_calls_started"], 0)
        self.assertEqual(recovered["approval_review_id"], approval["id"])
        self.assertFalse(
            any(
                (call.args[0].get("body") or {}).get("event") == "APPROVE"
                for call in recovery.call_args_list
            )
        )
        self.assertEqual(self._rescan_approval_intent()[1], intent)
        (receipt,) = receipts_for(approval["id"])
        self.assertEqual(receipt.writer_epoch, intent.writer_epoch)
        self.assertEqual(receipt.operation_id, intent.operation_id)
        self.assertEqual(receipt.payload_sha256, intent.payload_sha256)
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        head = "d" * 40
        history = self._successor_history(head)
        self.assertEqual(history.prior_findings, ())
        rc, out = self._review_successor(head, history)
        self.assertEqual((rc, out["check_conclusion"]), (0, "success"), out)
        self.assertEqual(self.pr.reviews[-1]["commit_id"], head)

    def _rescan_approval_intent(self):
        (pair,) = [
            (row, record)
            for row in self.pr.comments
            for record in extract_v6_record_markers(row["body"])
            if isinstance(record, WriteIntentRecord)
            and record.operation_id.endswith(":approval")
        ]
        return pair

    def test_legacy_same_second_approval_keeps_both_successor_gates_closed(
        self,
    ) -> None:
        self._approved_rescan_over_partial()
        _, scan, approval = self.pr.reviews
        row, record = self._rescan_approval_intent()
        row["body"] = format_v6_record_marker(
            replace(
                record, record_id=f"intent:{record.operation_id}:{record.writer_epoch}"
            )
        )
        # Legacy intents lack finding-specific supersession evidence even when
        # timestamps are ordered.
        (old,) = self._successor_history("d" * 40).prior_findings
        self.assertEqual(old.thread_id, "THREAD-1")
        self.assertTrue(old.blocks_approval)
        scan["submitted_at"] = approval["submitted_at"]
        self._assert_original_still_blocks_successor()

    def test_historical_rescan_requires_unambiguous_submission_order(self) -> None:
        self._approved_rescan_over_partial()
        head = "d" * 40
        original, scan, approval = self.pr.reviews
        # A pending review can receive its ID before the rescan and be
        # submitted after approval. Keep all three authenticated receipts.
        later = dict(
            original,
            id=original["id"] - 1,
            body="Another verdict",
            state="CHANGES_REQUESTED",
            submitted_at="2026-12-15T00:00:03Z",
        )

        def assert_open():
            (old,) = self._successor_history(head).prior_findings
            self.assertEqual(old.thread_id, "THREAD-1")
            self.assertTrue(old.blocks_approval)

        with patch.object(self.pr, "reviews", [later, original, scan, approval]):
            assert_open()
            with patch.dict(later, id=approval["id"] + 1):
                del later["commit_id"]
                assert_open()
            for commit in (None, "", "not a SHA", "x" * 40, 123):
                with (
                    self.subTest(commit=commit),
                    patch.dict(later, id=approval["id"] + 1, commit_id=commit),
                ):
                    assert_open()
            with patch.dict(later, commit_id="e" * 40):
                self.assertEqual(self._successor_history(head).prior_findings, ())
            # A higher ID submitted before the rescan cannot invalidate the
            # later pair just because the ID would sort after the approval.
            with patch.dict(
                later, id=approval["id"] + 1, submitted_at="2026-12-15T00:00:00.500Z"
            ):
                self.assertEqual(self._successor_history(head).prior_findings, ())
        for row, stamp in (
            (original, scan["submitted_at"]),
            (scan, "2026-12-15T00:00:03Z"),
            (approval, original["submitted_at"]),
            (original, None),
            (scan, "2026-02-30T00:00:00Z"),
            (approval, "2026-12-15T00:00:02"),
        ):
            with (
                self.subTest(review=row["id"], stamp=stamp),
                patch.dict(row, submitted_at=stamp),
            ):
                assert_open()
        # Delivery must make the same decision even when analysis omitted
        # the earlier finding. Do not rely on the order of the API rows.
        self.pr.reviews.insert(0, later)
        history = self._successor_history(head)
        rc, out = self._review_successor(head, replace(history, prior_findings=()))
        self.assertNotEqual(rc, 0)
        self.assertIn("approval_blocking_thread_open", out["post_delivery_diagnostics"])
        self.assertNotIn("approval_review_id", out)

    def test_historical_rescan_must_retain_its_publication_and_approval_proof(
        self,
    ) -> None:
        self._approved_rescan_over_partial()
        head = "d" * 40
        _, scan, approval = self.pr.reviews

        def assert_open():
            (old,) = self._successor_history(head).prior_findings
            self.assertEqual((old.prior_head_sha, old.thread_id), (HEAD_A, "THREAD-1"))
            self.assertTrue(old.blocks_approval)

        for description, row, change in (
            ("dismissed", approval, {"state": "DISMISSED"}),
            ("wrong head", approval, {"commit_id": "e" * 40}),
            ("edited approval", approval, {"body": "Edited " + approval["body"]}),
            ("edited rescan", scan, {"body": "Edited " + scan["body"]}),
            (
                "different writer",
                approval,
                {"user": dict(approval["user"], type="User")},
            ),
        ):
            with self.subTest(reason=description), patch.dict(row, change):
                assert_open()
        examined = set()
        for entry in self.pr.comments:
            for record in extract_v6_record_markers(entry["body"]):
                if not isinstance(
                    record,
                    (CompletionReceiptRecord, WriteIntentRecord, OwnerMarkerRecord),
                ):
                    continue
                if not record.operation_id.endswith((":approval", ":rescan:494")):
                    continue
                name = (type(record).__name__, record.operation_id)
                examined.add(name)
                with (
                    self.subTest(removed=name),
                    patch.object(
                        self.pr,
                        "comments",
                        [row for row in self.pr.comments if row is not entry],
                    ),
                ):
                    assert_open()
                if isinstance(record, (WriteIntentRecord, OwnerMarkerRecord)):
                    changed = replace(record, generation=100)
                    with (
                        self.subTest(changed=name),
                        patch.dict(entry, body=format_v6_record_marker(changed)),
                    ):
                        assert_open()
        self.assertEqual(len(examined), 5)

        # History preparation and delivery are separate reads. Lose the
        # approval receipt between them while the native pair stays intact.
        history = self._successor_history(head)
        self.assertEqual(history.prior_findings, ())
        before = copy.deepcopy(self.pr.reviews)
        (approval_receipt,) = [
            entry
            for entry in self.pr.comments
            for record in extract_v6_record_markers(entry["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.operation_id.endswith(":approval")
            and record.github_effect_id == approval["id"]
        ]
        self.pr.comments.remove(approval_receipt)
        self.assertEqual(self.pr.reviews, before)
        rc, out = self._review_successor(head, history)
        self.assertNotEqual(rc, 0)
        self.assertIn("approval_blocking_thread_open", out["post_delivery_diagnostics"])
        self.assertNotIn("approval_review_id", out)
        self.assertEqual(self.pr.reviews[: len(before)], before)
        self.assertFalse(
            any(
                review.get("state") == "APPROVED" and review.get("commit_id") == head
                for review in self.pr.reviews
            )
        )
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def _duplicate_origin_delivery(
        self, *, blocking: bool
    ) -> tuple[int, dict[str, Any]]:
        self._approved_rescan_over_partial(blocking=blocking)
        duplicate = copy.deepcopy(self.pr.review_threads[0])
        duplicate["id"] = "THREAD-2"
        self.pr.review_threads.append(duplicate)
        head = "d" * 40
        history = self._successor_history(head)
        self.assertCountEqual(
            [finding.thread_id for finding in history.prior_findings],
            ["THREAD-1", "THREAD-2"],
        )
        # Exercise the independent live check even without a carried blocker.
        rc, out = self._review_successor(head, replace(history, prior_findings=()))
        self.assertEqual(
            [thread["isResolved"] for thread in self.pr.review_threads], [False, False]
        )
        return rc, out

    def test_duplicate_open_blocking_threads_block_rescan_approval(self) -> None:
        self._seed_original_finding(blocking=True)
        duplicate = copy.deepcopy(self.pr.review_threads[0])
        duplicate["id"] = "THREAD-2"
        self.pr.review_threads.append(duplicate)
        fresh = self._rescan_above_original_thread()
        self.assertIn(
            "approval_blocking_thread_open", fresh["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", fresh)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "COMMENTED"]
        )
        self.assertEqual(
            [thread["isResolved"] for thread in self.pr.review_threads], [False, False]
        )

    def test_duplicate_open_advisory_threads_allow_rescan_without_supersedes(
        self,
    ) -> None:
        self._seed_original_finding(blocking=False)
        duplicate = copy.deepcopy(self.pr.review_threads[0])
        duplicate["id"] = "THREAD-2"
        self.pr.review_threads.append(duplicate)
        fresh = self._rescan_above_original_thread()
        self.assertEqual(fresh["approval_review_id"], self.pr.reviews[-1]["id"])
        _, intent = self._rescan_approval_intent()
        self.assertNotIn(":supersedes:", intent.record_id)
        self.assertEqual(
            [thread["isResolved"] for thread in self.pr.review_threads], [False, False]
        )

    def test_resolved_duplicate_does_not_block_superseding_the_remaining_open_root(
        self,
    ) -> None:
        self._seed_original_finding(blocking=True)
        resolved_dup = copy.deepcopy(self.pr.review_threads[0])
        resolved_dup["id"] = "THREAD-2"
        resolved_dup["isResolved"] = True
        self.pr.review_threads.append(resolved_dup)
        fresh = self._rescan_above_original_thread()
        self.assertEqual(fresh["approval_review_id"], self.pr.reviews[-1]["id"])
        self._stamp_review_order()
        original = self.pr.reviews[0]
        _, intent = self._rescan_approval_intent()
        evidence = _ReviewEvidence(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha="d" * 40,
            app_id=APP_ID,
            app_slug="reviewsensei[bot]",
            configured_bot_id=original["user"]["id"],
            fetch_comments=lambda: self.pr.comments,
            fetch_reviews=lambda: self.pr.reviews,
        )
        (instance,) = evidence.review_targets(original["id"]).instances
        open_digest = _superseded_root_digest(original["id"], instance, "THREAD-1")
        resolved_digest = _superseded_root_digest(original["id"], instance, "THREAD-2")
        self.assertIn(f":supersedes:{open_digest}", intent.record_id)
        self.assertNotIn(resolved_digest, intent.record_id)
        head = "d" * 40
        history = self._successor_history(head)
        self.assertEqual(history.prior_findings, ())
        # Reopening the resolved duplicate restores ambiguity on both gates.
        with patch.dict(resolved_dup, isResolved=False):
            reopened = self._successor_history(head)
            self.assertCountEqual(
                [finding.thread_id for finding in reopened.prior_findings],
                ["THREAD-1", "THREAD-2"],
            )
            rc_blocked, out_blocked = self._review_successor(
                head, replace(reopened, prior_findings=())
            )
            self.assertNotEqual(rc_blocked, 0)
            self.assertIn(
                "approval_blocking_thread_open",
                out_blocked["post_delivery_diagnostics"],
            )
            self.assertNotIn("approval_review_id", out_blocked)
        rc, out = self._review_successor(head, history)
        self.assertEqual((rc, out["check_conclusion"]), (0, "success"), out)
        self.assertEqual(out["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(
            [thread["isResolved"] for thread in self.pr.review_threads], [False, True]
        )

    def test_approval_supersession_capacity_holds_at_intent_boundary(self) -> None:
        operation_id = f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A}:approval"
        rescan_receipt = CompletionReceiptRecord(
            record_id=f"receipt:v6:{REPO_ID}:{PR_NUMBER}:rescan:494:1",
            operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:rescan:494",
            writer_epoch=1,
            github_effect_id=502,
            payload_sha256="a" * 64,
            completed_at="2026-12-15T00:00:01Z",
        )
        prefix = (
            f"intent:{operation_id}:1:rescan:"
            f"{canonical_sha256(record_to_dict(rescan_receipt))}:supersedes:"
        )
        remaining = _MAX_APPROVAL_INTENT_ID_BYTES - len(prefix.encode("utf-8"))
        # Each 64-hex digest takes 65 bytes including its comma separator.
        fitting_count = (remaining + 1) // 65
        fitting = [f"{i:064x}" for i in range(fitting_count)]
        # Pad the exact boundary by adjusting the operation string only for the
        # pure encoding check, then verify real digests crossing the cap hold.
        exact_pad_len = _MAX_APPROVAL_INTENT_ID_BYTES - len(
            (prefix + ",".join(fitting)).encode("utf-8")
        )
        self.assertGreaterEqual(exact_pad_len, 0)
        self.assertLess(exact_pad_len, 65)
        exact_id = _approval_intent_id(
            operation_id + ("x" * exact_pad_len), 1, rescan_receipt, fitting
        )
        self.assertEqual(len(exact_id.encode("utf-8")), _MAX_APPROVAL_INTENT_ID_BYTES)
        rescan_sha = canonical_sha256(record_to_dict(rescan_receipt))
        fitting_intent = WriteIntentRecord(
            record_id=exact_id,
            operation_id=operation_id,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_approval_publish",
            payload_sha256="b" * 64,
            target_digest="c" * 64,
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        comment_body = format_v6_record_comment(fitting_intent)
        marker_line = next(
            line
            for line in comment_body.splitlines()
            if line.startswith("<!-- reviewsensei:v6:")
        )
        self.assertEqual(parse_v6_record_marker(marker_line), fitting_intent)
        (recovered_intent,) = extract_v6_record_markers(comment_body)
        self.assertIsInstance(recovered_intent, WriteIntentRecord)
        self.assertEqual(recovered_intent, fitting_intent)
        self.assertIn(f":rescan:{rescan_sha}:supersedes:", recovered_intent.record_id)
        recovered_roots = recovered_intent.record_id.split(":supersedes:", 1)[1].split(
            ","
        )
        self.assertEqual(recovered_roots, fitting)
        with self.assertRaisesRegex(
            ValueError, "approval_supersession_capacity_exceeded"
        ):
            _approval_intent_id(
                operation_id + ("x" * (exact_pad_len + 1)), 1, rescan_receipt, fitting
            )

        overflow = [*fitting, f"{fitting_count:064x}"]
        self.assertGreater(
            len((prefix + ",".join(overflow)).encode("utf-8")),
            _MAX_APPROVAL_INTENT_ID_BYTES,
        )
        evidence = _ReviewEvidence(
            repository=f"{OWNER}/{REPO}",
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            app_id=APP_ID,
            app_slug="reviewsensei[bot]",
            configured_bot_id=None,
            fetch_comments=lambda: self.pr.comments,
            fetch_reviews=lambda: self.pr.reviews,
        )
        writer = V6ApprovalWriter(
            generation=1,
            writer_epoch=1,
            before_write=lambda *_: self.fail("must not persist intent or approve"),
        )
        rescan_intent = WriteIntentRecord(
            record_id=f"intent:{rescan_receipt.operation_id}:1",
            operation_id=rescan_receipt.operation_id,
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256="a" * 64,
            target_digest="d" * 64,
            generation=1,
            target_location=f"/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}/reviews",
        )
        with (
            patch.object(
                evidence,
                "owned_reviews",
                {502: {"id": 502, "state": "COMMENTED", "commit_id": HEAD_A}},
            ),
            patch.object(
                evidence,
                "_proof_for_review",
                return_value=SimpleNamespace(intent=rescan_intent),
            ),
        ):
            approval_id, diagnostics = _publish_eligible_approval(
                dual_client=DualCredentialGitHubClient(
                    workflow_token_transport=_ScriptedTransport(self.pr.handle_wf),
                    broker_app_transport=_ScriptedTransport(self.pr.handle_app),
                ),
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                event=GitHubEventKind.ISSUE_COMMENT,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                expected_app_id=APP_ID,
                expected_bot_login="reviewsensei[bot]",
                expected_bot_user_id=None,
                native_bot_user_id=None,
                now_epoch=None,
                evidence=evidence,
                owned_reviews={},
                writer=writer,
                check_confirmed=True,
                confirmed_rescan=rescan_receipt,
                superseded_roots=overflow,
            )
        self.assertIsNone(approval_id)
        self.assertEqual(diagnostics, ("approval_supersession_capacity_exceeded",))
        self.assertEqual(self.pr.reviews, [])
        self.assertEqual(self.pr.comments, [])

    def test_ambiguous_origin_threads_cannot_share_a_rescan_proof(self) -> None:
        rc, out = self._duplicate_origin_delivery(blocking=True)
        self.assertNotEqual(rc, 0)
        self.assertIn("approval_blocking_thread_open", out["post_delivery_diagnostics"])
        self.assertNotIn("approval_review_id", out)

    def test_duplicate_classified_advisories_stay_open_without_blocking(self) -> None:
        rc, out = self._duplicate_origin_delivery(blocking=False)
        self.assertEqual((rc, out["check_conclusion"]), (0, "success"), out)
        self.assertEqual(out["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(self.pr.reviews[-1]["commit_id"], "d" * 40)

    def test_dismissed_rescan_approval_does_not_satisfy_next_head(self) -> None:
        self._approved_rescan_over_partial()
        self.pr.reviews[-1]["state"] = "DISMISSED"
        head = "d" * 40
        history = self._successor_history(head)
        self.assertEqual(len(history.prior_findings), 1)
        # Even a clean new analysis cannot skip independent delivery checks.
        rc, out = self._review_successor(head, replace(history, prior_findings=()))
        self.assertNotEqual(rc, 0)
        self.assertIn("approval_blocking_thread_open", out["post_delivery_diagnostics"])
        self.assertNotIn("approval_review_id", out)

    def test_an_approval_on_the_origin_does_not_retire_a_different_open_thread(
        self,
    ) -> None:
        self._approved_rescan_over_partial()
        other = "e" * 40
        self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    path="src/b.py",
                    line=1,
                    body="Check the other path.",
                    blocking=True,
                    effective_blocking=True,
                ),
            ),
            review_head=other,
            review_status="partial",
        )
        head = "d" * 40
        history = self._successor_history(head)
        self.assertEqual(
            [(row.prior_head_sha, row.thread_id) for row in history.prior_findings],
            [(other, "THREAD-2")],
        )
        rc, out = self._review_successor(head, replace(history, prior_findings=()))
        self.assertNotEqual(rc, 0)
        self.assertIn("approval_blocking_thread_open", out["post_delivery_diagnostics"])
        self.assertNotIn("approval_review_id", out)

    def test_scoped_advisory_from_an_earlier_qualified_review_allows_approval(
        self,
    ) -> None:
        note = ReviewComment(
            path="src/a.py", line=2, body="Prefer a descriptive name.", blocking=False
        )
        self._seed_review_envelope_and_thread(comments=(note,), review_head="e" * 40)
        (saved,) = extract_v6_record_markers(self.pr.comments.pop(0)["body"])
        self._append_partitioned_result(saved)
        fresh = self._rescan_above_original_thread()
        self.assertEqual(fresh["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_scoped_blocker_from_an_earlier_qualified_review_withholds_approval(
        self,
    ) -> None:
        note = ReviewComment(
            path="src/a.py", line=2, body="A required fixture change.", blocking=True
        )
        self._seed_review_envelope_and_thread(comments=(note,), review_head="e" * 40)
        fresh = self._rescan_above_original_thread()
        self.assertIn(
            "approval_blocking_thread_open", fresh["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", fresh)
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_historical_inline_requires_agreeing_base_tags(self) -> None:
        note = ReviewComment(path="a.py", line=1, body="Fixture note", blocking=False)
        self._seed_review_envelope_and_thread(comments=(note,), review_head="e" * 40)
        marker = self.pr.comments[0]
        (saved,) = extract_v6_record_markers(marker["body"])
        self.assertIn(f"v6:base_sha:{BASE_SHA}", saved.required_evidence_digests)

        def with_base_alias(base: str) -> str:
            record = replace(
                saved,
                required_evidence_digests=(
                    *saved.required_evidence_digests,
                    f"v6:base:{base}",
                ),
            )
            return format_v6_record_marker(record)

        with patch.dict(marker, body=with_base_alias("c" * 40)):
            held = self._rescan_above_original_thread()
        self.assertIn(
            "approval_thread_classification_unverified",
            held["post_delivery_diagnostics"],
        )
        self.assertNotIn("approval_review_id", held)
        with patch.dict(marker, body=with_base_alias(BASE_SHA)):
            rc, verified = self._verify(620)
        self.assertEqual(rc, 0, verified)
        self.assertEqual(verified["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_unclassified_scoped_advisory_needs_a_matching_whole_finding_disposition(
        self,
    ) -> None:
        note = ReviewComment(
            path="src/a.py", line=2, body="Earlier fixture note", blocking=False
        )
        prior_head = "e" * 40
        (fp,) = self._seed_review_envelope_and_thread(
            comments=(note,), review_head=prior_head, legacy_batch_result=True
        )
        # The current review requests resolution of the prior finding. Its
        # historical marker does not establish whether a human decision is due.
        prior = PriorFinding.from_mapping(note.to_dict(), prior_head_sha=prior_head)
        assert prior is not None
        context = replace(
            self._fresh_context(),
            prior_head_sha=prior_head,
            prior_findings=(prior,),
            incremental_changed_paths=(note.path,),
            incremental_changed_lines={note.path: frozenset({2})},
        )
        fresh = self._rescan_above_original_thread(context)
        self.assertEqual(fresh.get("resolved_thread_ids", []), [])
        self.assertIn(
            "approval_thread_classification_unverified",
            fresh["post_delivery_diagnostics"],
        )
        self.assertNotIn("approval_review_id", fresh)
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

        timestamp = "2026-11-29T01:00:00Z"
        for source_id, head, target in (
            (601, prior_head, fp),
            (602, HEAD_A, "f" * 64),
            (603, HEAD_A, fp),
        ):
            with self.subTest(source_id=source_id):
                disposition = {
                    "actor": "maintainer",
                    "action": "accept-risk",
                    "head_sha": head,
                    "fingerprint": target,
                    "reason": "Reviewed fixture",
                    "recorded_at": timestamp,
                }
                state = MaintainerStateRecord(
                    record_id=f"state-{source_id}",
                    operation_id=f"operation-{source_id}",
                    pr_head_sha=head,
                    actor="maintainer",
                    updated_at=timestamp,
                    paused=False,
                    dispositions=(disposition,),
                    reassessed_human_fingerprints=(fp,),
                )
                self.pr.add_comment(format_v6_record_marker(state), is_app=True)
                if head == HEAD_A and target == fp:
                    root = self.pr.review_threads[0]["comments"]["nodes"][0]
                    for check_id, fields in (
                        (604, {"originalCommit": {"oid": HEAD_A}}),
                        (605, {"body": root["body"] + "\n" + root["body"]}),
                    ):
                        with patch.dict(root, fields):
                            _, held = self._verify(check_id)
                            self.assertIn(
                                "approval_thread_classification_unverified",
                                held["post_delivery_diagnostics"],
                            )
                            self.assertNotIn("approval_review_id", held)
                rc, verified = self._verify(source_id)
                self.assertEqual(rc, 0, verified)
                self.assertEqual(verified["model_calls_started"], 0)
                if head == HEAD_A and target == fp:
                    self.assertEqual(
                        verified["approval_review_id"], self.pr.reviews[-1]["id"]
                    )
                else:
                    self.assertIn(
                        "approval_thread_classification_unverified",
                        verified["post_delivery_diagnostics"],
                    )
                    self.assertNotIn("approval_review_id", verified)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews],
            ["COMMENTED", "COMMENTED", "APPROVED"],
        )

    def test_verify_holds_a_newer_multi_envelope_review(self) -> None:
        self._seed_review_envelope_and_thread(comments=())
        (earlier,) = extract_v6_record_markers(self.pr.comments[0]["body"])
        payloads = (earlier.findings_payload[0], earlier.findings_payload[0])
        newer = replace(
            earlier,
            record_id="result:later",
            operation_id="later",
            findings_payload=payloads,
            payload_sha256=canonical_sha256(payloads),
        )
        for source_id, partitioned in ((615, False), (616, True)):
            with (
                self.subTest(partitioned=partitioned),
                patch.object(self.pr, "check_runs", []),
                patch.object(self.pr, "comments", list(self.pr.comments)),
            ):
                if partitioned:
                    self._append_partitioned_result(newer)
                else:
                    self.pr.add_comment(format_v6_record_marker(newer))
                _, held = self._verify(source_id)
                self.assertEqual(
                    held["diagnostic"], "approval_review_result_unverified", held
                )
                self.assertNotEqual(held["check_conclusion"], "success")
                self.assertNotIn("approval_review_id", held)
                self.assertEqual(held["model_calls_started"], 0)
                self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])

    def test_verify_holds_when_latest_partition_is_unreceipted_or_incomplete(
        self,
    ) -> None:
        self._seed_review_envelope_and_thread(comments=())
        initial = self.pr.comments[0]
        (result,) = extract_v6_record_markers(initial["body"])
        self.assertIsInstance(result, UnresolvedResultRecord)
        part_id = self._append_partitioned_result(
            replace(result, operation_id="later-review")
        )
        manifest_id = self.pr.comments[-1]["id"]
        for source_id, excluded_id, reason in (
            (461, None, "approval_review_receipt_unverified"),
            (462, part_id, "approval_review_result_unverified"),
            (469, manifest_id, "approval_review_result_unverified"),
        ):
            visible = [c for c in self.pr.comments if c["id"] != excluded_id]
            with (
                self.subTest(excluded_id=excluded_id),
                patch.object(self.pr, "check_runs", []),
                patch.object(self.pr, "comments", visible),
            ):
                _, held = self._verify(source_id)
                self.assertEqual(held["diagnostic"], reason, held)
                self.assertIn(reason, held["post_delivery_diagnostics"])
                self.assertNotEqual(held["check_conclusion"], "success")
                self.assertNotIn("approval_review_id", held)
                self.assertEqual(held["model_calls_started"], 0)
                self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])

        # Once a later, complete reviewed result exists, an earlier missing part
        # does not invalidate it.
        incomplete_manifest = self.pr.comments[-1]
        self.pr.comments = [incomplete_manifest]
        self._seed_review_envelope_and_thread(comments=())
        self.assertIs(self.pr.comments[0], incomplete_manifest)
        self.assertTrue(
            any(
                "unresolved:op-initial-review" in c["body"]
                for c in self.pr.comments[1:]
            )
        )
        _, verified = self._verify(470)
        self.assertEqual(verified["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(verified["model_calls_started"], 0)

    def test_verify_holds_a_completed_result_without_trusted_bindings(self) -> None:
        self._seed_review_envelope_and_thread(comments=(), include_binding=False)
        _, outcome = self._verify(418)
        self.assertEqual(outcome["diagnostic"], "v6_review_binding_unverified")
        self.assertEqual(outcome["model_calls_started"], 0)
        self.assertNotIn("approval_review_id", outcome)

    def _verify_changed_inputs(self) -> None:
        context = self._fresh_context()
        self.source_comment.update(id=425, body="@reviewsensei verify")
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=context,
        ):
            rc, outcome = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, outcome)
        self.assertEqual(context.service.review.call_count, 1)
        self.assertEqual(outcome["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(
            [r["state"] for r in self.pr.reviews],
            ["COMMENTED", "COMMENTED", "APPROVED"],
        )

    def test_verify_reestablishes_review_after_retarget_with_the_same_head(
        self,
    ) -> None:
        self._seed_review_envelope_and_thread(comments=())
        self.pull["base"]["sha"] = self.pr.base_sha = "c" * 40
        self._verify_changed_inputs()

    def test_verify_reestablishes_review_after_trusted_policy_changes(self) -> None:
        self._seed_review_envelope_and_thread(comments=())
        config_path = self.tmp / ".reviewsensei.yml"
        config_path.write_text(
            config_path.read_text(encoding="utf-8") + "  automatic_reviews: false\n",
            encoding="utf-8",
        )
        self._verify_changed_inputs()

    def test_verify_reestablishes_review_after_trusted_config_changes(self) -> None:
        self._seed_review_envelope_and_thread(comments=())
        config_path = self.tmp / ".reviewsensei.yml"
        config_path.write_text(
            config_path.read_text(encoding="utf-8").replace(
                "model: qwen3.5:4b", "model: fixture-model", 1
            ),
            encoding="utf-8",
        )
        self._verify_changed_inputs()

    def _initial_review_plan(self) -> BatchPlanRecord:
        context = self._fresh_context()
        return BatchPlanRecord(
            record_id="plan:op-initial-review",
            operation_id="op-initial-review",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            pr_head_sha=HEAD_A,
            inventory_sha256=context.inventory_sha256,
            policy_digest=context.policy_digest,
            configuration_digest=context.configuration_digest,
            max_provider_calls=2,
            batches=tuple(b.to_plan_dict() for b in context.planned_batches),
            non_text_changes=(),
        )

    def test_verify_uses_latest_plan_across_partitioned_and_inline_history(
        self,
    ) -> None:
        plan = self._initial_review_plan()
        older = replace(
            plan,
            record_id="plan:older",
            operation_id="older",
            inventory_sha256="0" * 64,
        )
        _, parts, manifest = _split_batch_plan_into_parts(older, input_digest="fixture")
        for record in (*parts, manifest, plan):
            self.pr.add_comment(format_v6_record_marker(record), is_app=True)
        self._seed_review_envelope_and_thread(
            comments=(), inventory_sha256=plan.inventory_sha256
        )
        _, outcome = self._verify(426)
        self.assertEqual(outcome["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(outcome["model_calls_started"], 0)

    def test_verify_uses_the_plan_that_governed_the_retained_result(self) -> None:
        plan = self._initial_review_plan()
        for source_id, placement, tagged, approved in (
            (480, "after", False, False),
            (481, "between_parts_and_manifest", False, False),
            (482, "before", False, True),
            (483, "after", True, True),
        ):
            with (
                self.subTest(placement=placement, tagged=tagged),
                patch.object(self.pr, "check_runs", []),
                patch.object(self.pr, "comments", []),
                patch.object(self.pr, "reviews", []),
            ):
                if placement == "before":
                    self.pr.add_comment(format_v6_record_marker(plan))
                self._seed_review_envelope_and_thread(
                    comments=(), include_binding=tagged
                )
                if placement == "after":
                    self.pr.add_comment(format_v6_record_marker(plan))
                elif placement == "between_parts_and_manifest":
                    (result,) = extract_v6_record_markers(
                        self.pr.comments.pop(0)["body"]
                    )
                    self.assertIsInstance(result, UnresolvedResultRecord)
                    self._append_partitioned_result(result, interleaved_plan=plan)
                rc, outcome = self._verify(source_id)
                self.assertEqual(rc, 0, outcome)
                self.assertEqual(outcome["model_calls_started"], 0)
                if approved:
                    self.assertEqual(
                        outcome["approval_review_id"], self.pr.reviews[-1]["id"]
                    )
                    self.assertEqual(
                        [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
                    )
                else:
                    self.assertEqual(
                        outcome["diagnostic"], "v6_review_binding_unverified"
                    )
                    self.assertNotIn("approval_review_id", outcome)
                    self.assertEqual(
                        [r["state"] for r in self.pr.reviews], ["COMMENTED"]
                    )

    def test_ambiguous_existing_approval_withholds_a_second_native_post(self) -> None:
        self._seed_review_envelope_and_thread(comments=())
        original = self.pr.add_review(
            "Previously approved", commit_id=HEAD_A, state="APPROVED"
        )
        actor_type = original["user"].pop("type")
        _, held = self._verify(427)
        self.assertIn(
            "approval_existing_writer_unverified", held["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", held)
        original["user"]["type"] = actor_type
        original["commit_id"] = ""
        _, unreadable = self._verify(439)
        self.assertIn(
            "approval_reviews_scan_failed", unreadable["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", unreadable)
        original["commit_id"] = HEAD_A
        _, unbound = self._verify(428)
        self.assertIn(
            "approval_receipt_ambiguous", unbound["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", unbound)
        _, payload = _approval_payload(
            HEAD_A, f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A}:approval"
        )
        original["body"] = payload["body"]
        _, resolved = self._verify(429)
        self.assertEqual(resolved["approval_review_id"], original["id"])
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )

    def test_verify_keeps_clean_check_if_approval_evaluation_raises(self) -> None:
        self._seed_review_envelope_and_thread(comments=())
        with patch(
            "review_sensei_github.v6_post_delivery._maybe_publish_approval",
            side_effect=RuntimeError("private fixture text"),
        ):
            rc, outcome = self._verify(411)
        self.assertEqual(rc, 0, outcome)
        self.assertEqual(outcome["check_conclusion"], "success")
        self.assertEqual(
            outcome["post_delivery_diagnostics"], ["approval_evaluation_unavailable"]
        )
        self.assertNotIn(
            "private fixture text", (self.tmp / "summary").read_text(encoding="utf-8")
        )
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])

    def test_unlabelled_approval_requires_the_verified_review_writer_id(self) -> None:
        self._seed_review_envelope_and_thread(comments=())
        _, payload = _approval_payload(
            HEAD_A, f"v6:{REPO_ID}:{PR_NUMBER}:{HEAD_A}:approval"
        )
        native = self.pr.add_review(payload["body"], commit_id=HEAD_A, state="APPROVED")
        native.pop("performed_via_github_app")
        actor = native["user"]
        intent_comment = next(
            c for c in self.pr.comments if "intent:initial" in c["body"]
        )
        for source_id, user in ((463, actor), (464, intent_comment["user"])):
            with self.subTest(source_id=source_id), patch.dict(user):
                if user is actor:
                    user["id"] += 1
                else:
                    del user["id"]
                _, held = self._verify(source_id)
                self.assertEqual(held["check_conclusion"], "success")
                self.assertIn(
                    "approval_existing_writer_unverified",
                    held["post_delivery_diagnostics"],
                )
                self.assertNotIn("approval_review_id", held)
        _, verified = self._verify(465)
        self.assertEqual(verified["approval_review_id"], native["id"])
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )

    def test_verify_reconciles_lost_approval_response_without_another_post(
        self,
    ) -> None:
        self._seed_review_envelope_and_thread(comments=())
        send = self.pr.handle_app
        attempts = []
        verified_paths = []

        def lose_response(call):
            response = send(call)
            if call["method"] == "GET" and "/reviews/" in call["path"]:
                verified_paths.append(call["path"])
            if (call.get("body") or {}).get("event") == "APPROVE":
                attempts.append(call["path"])
                self.pr.reviews[-1].pop("performed_via_github_app")
                raise TimeoutError("response lost after storage")
            return response

        with patch.object(self.pr, "handle_app", side_effect=lose_response):
            _, first = self._verify(412)
            _, replay = self._verify(413)
        self.assertTrue(first["lease_released"], first)
        self.assertEqual(first["approval_review_id"], replay["approval_review_id"])
        self.assertEqual(len(attempts), 1)
        self.assertIn(f"{attempts[0]}/{first['approval_review_id']}", verified_paths)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )

    def test_verify_holds_unconfirmed_approval_and_preserves_the_review_check(
        self,
    ) -> None:
        self._seed_review_envelope_and_thread(comments=())
        send = self.pr.handle_app
        attempts = []

        def no_receipt(call):
            if (call.get("body") or {}).get("event") == "APPROVE":
                attempts.append(call["path"])
                raise TimeoutError("response unavailable")
            return send(call)

        with patch.object(self.pr, "handle_app", side_effect=no_receipt):
            rc, outcome = self._verify(414)
            self.assertEqual(rc, 1, outcome)
            self.assertFalse(outcome["lease_released"])
            self.assertEqual(outcome["status"], "hold")
            self.assertEqual(outcome["check_conclusion"], "success")
            self.assertIn(
                "approval_write_outcome_unverified",
                outcome["post_delivery_diagnostics"],
            )
            self.assertNotIn("approval_review_id", outcome)
            self._verify(415)
        self.assertEqual(len(attempts), 1)
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])

    def _start_approval_with_lost_initial_readback(self) -> tuple[int, int]:
        self._seed_review_envelope_and_thread(comments=())
        send = self.pr.handle_app
        approval_attempts = []

        def lose_initial_readback(call):
            response = send(call)
            if (call.get("body") or {}).get("event") == "APPROVE":
                approval_attempts.append(call["path"])
                raise TimeoutError("approval response unavailable")
            if call["method"] == "GET" and "/reviews/" in call["path"]:
                raise TimeoutError("initial native readback unavailable")
            return response

        with patch.object(self.pr, "handle_app", side_effect=lose_initial_readback):
            rc, first = self._verify(466)
        self.assertEqual(rc, 1, first)
        self.assertFalse(first["lease_released"])
        self.assertEqual(first["check_conclusion"], "success")
        self.assertIn(
            "approval_write_outcome_unverified", first["post_delivery_diagnostics"]
        )
        self.assertEqual(len(approval_attempts), 1)
        return first["lease_epoch"], self.pr.reviews[-1]["id"]

    def test_successor_verify_records_adopted_approval_once(self) -> None:
        original_epoch, approval_id = self._start_approval_with_lost_initial_readback()
        rc, recovered = self._verify(467)
        self.assertEqual(rc, 0, recovered)
        self.assertTrue(recovered["lease_released"])
        self.assertEqual(recovered["coordinator_state"], "IDLE")
        self.assertEqual(recovered["approval_review_id"], approval_id)
        self.assertEqual(recovered["model_calls_started"], 0)
        reconciles = [
            payload
            for route, payload in self.store.calls
            if route == "/github/v6/lease/complete-reconcile"
            and payload["reconciliation_outcome"] == "adopted_missing_receipt"
        ]
        self.assertEqual(len(reconciles), 1)
        resolutions = reconciles[0]["reconciliation_evidence"]["intent_resolutions"]
        (resolution,) = [
            r for r in resolutions if r["operation_id"].endswith(":approval")
        ]
        (check_resolution,) = [
            r for r in resolutions if r["operation_id"].endswith(":check")
        ]
        (reply_resolution,) = [
            r for r in resolutions if ":command:466" in r["operation_id"]
        ]
        self.assertEqual(len(resolutions), 3)
        self.assertEqual(check_resolution["resolution"], "receipt_present")
        self.assertEqual(reply_resolution["resolution"], "receipt_present")
        self.assertEqual(resolution["resolution"], "adopted_effect")
        self.assertEqual(resolution["native_effect_id"], approval_id)
        _, replay = self._verify(468)
        self.assertEqual(replay["approval_review_id"], approval_id)
        self.assertEqual(replay["model_calls_started"], 0)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )
        records = [
            r
            for comment in self.pr.comments
            for r in extract_v6_record_markers(comment["body"])
            if getattr(r, "operation_id", None) == resolution["operation_id"]
        ]
        (intent,) = [r for r in records if isinstance(r, WriteIntentRecord)]
        (receipt,) = [r for r in records if isinstance(r, CompletionReceiptRecord)]
        self.assertEqual(intent.writer_epoch, original_epoch)
        self.assertGreater(recovered["lease_epoch"], intent.writer_epoch)
        self.assertEqual(receipt.writer_epoch, intent.writer_epoch)
        self.assertEqual(receipt.payload_sha256, intent.payload_sha256)
        self.assertEqual(receipt.github_effect_id, approval_id)

    def test_verified_approval_survives_a_failed_successor_receipt_write(self) -> None:
        original_epoch, approval_id = self._start_approval_with_lost_initial_readback()
        send = self.pr.handle_app
        attach_attempts = []

        def lose_receipt_before_storage(call):
            text = (call.get("body") or {}).get("body", "")
            for record in extract_v6_record_markers(text, strict=False):
                if (
                    isinstance(record, CompletionReceiptRecord)
                    and record.github_effect_id == approval_id
                ):
                    attach_attempts.append(record)
                    raise TimeoutError("receipt could not be stored")
            return send(call)

        with patch.object(
            self.pr, "handle_app", side_effect=lose_receipt_before_storage
        ):
            rc, interrupted = self._verify(471)
        self.assertEqual(rc, 1, interrupted)
        self.assertFalse(interrupted["lease_released"])
        self.assertNotIn("approval_review_id", interrupted)
        self.assertEqual(len(attach_attempts), 1)
        self.assertEqual(attach_attempts[0].writer_epoch, original_epoch)

        native_path = f"/repos/{self.slug}/pulls/{PR_NUMBER}/reviews/{approval_id}"

        def missing_confirmation(call):
            if call["method"] == "GET" and call["path"] == native_path:
                return 404, {}, {"message": "Unavailable"}
            return send(call)

        with patch.object(self.pr, "handle_app", side_effect=missing_confirmation):
            rc, withheld = self._verify(472)
        self.assertEqual(rc, 1, withheld)
        self.assertFalse(withheld["lease_released"])
        self.assertEqual(withheld["check_conclusion"], "success")
        self.assertIn(
            "approval_write_outcome_unverified", withheld["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", withheld)
        for source_id in (473, 474):
            rc, recovered = self._verify(source_id)
            self.assertEqual(rc, 0, recovered)
            self.assertTrue(recovered["lease_released"])
            self.assertEqual(recovered["approval_review_id"], approval_id)
            self.assertEqual(recovered["model_calls_started"], 0)
        receipts = [
            record
            for c in self.pr.comments
            for record in extract_v6_record_markers(c["body"])
            if isinstance(record, CompletionReceiptRecord)
            and record.github_effect_id == approval_id
        ]
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0].writer_epoch, original_epoch)
        self.assertEqual(receipts[0].payload_sha256, attach_attempts[0].payload_sha256)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )

    def test_verify_holds_when_targeted_approval_readback_disagrees(self) -> None:
        self._seed_review_envelope_and_thread(comments=())
        send = self.pr.handle_app
        attempts = []

        def uncertain(call):
            status, headers, body = send(call)
            if (call.get("body") or {}).get("event") == "APPROVE":
                attempts.append(call["path"])
                raise TimeoutError("response lost after storage")
            if call["method"] == "GET" and "/reviews/" in call["path"]:
                body = {**body, "id": body["id"] + 1}
            return status, headers, body

        with patch.object(self.pr, "handle_app", side_effect=uncertain):
            _, held = self._verify(429)
            self.assertFalse(held["lease_released"])
            self.assertIn(
                "approval_write_outcome_unverified", held["post_delivery_diagnostics"]
            )
            self.assertNotIn("approval_review_id", held)
            self._verify(430)
        self.assertEqual(len(attempts), 1)

    def test_definitive_approval_rejection_has_a_recoverable_non_submission_proof(
        self,
    ) -> None:
        self._seed_review_envelope_and_thread(comments=())
        send = self.pr.handle_app

        def rejected(call):
            if (call.get("body") or {}).get("event") == "APPROVE":
                return (
                    422,
                    {"X-RateLimit-Remaining": str(DEFAULT_APP_CHECKPOINT_RESERVE)},
                    {"message": "Validation Failed"},
                )
            return send(call)

        with patch.object(self.pr, "handle_app", side_effect=rejected):
            _, denied = self._verify(431)
        self.assertEqual(denied["check_conclusion"], "success")
        self.assertIn(
            "definitive_github_rejection_422", denied["post_delivery_diagnostics"]
        )
        self.assertTrue(denied["lease_released"], denied)
        self.assertNotIn("approval_review_id", denied)
        proofs = [
            r
            for c in self.pr.comments
            for r in extract_v6_record_markers(c["body"])
            if isinstance(r, NonSubmissionProofRecord)
        ]
        self.assertEqual(
            [(p.proof_kind, p.http_status) for p in proofs],
            [("definitive_github_rejection", 422)],
        )
        _, later = self._verify(432)
        self.assertEqual(later["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )

    def test_base_change_after_intent_records_no_approval_dispatch(self) -> None:
        self._seed_review_envelope_and_thread(comments=())
        send = self.pr.handle_app
        approvals = []

        def retarget_after_intent(call):
            response = send(call)
            payload = call.get("body") or {}
            if payload.get("event") == "APPROVE":
                approvals.append(call["path"])
            if any(
                isinstance(r, WriteIntentRecord)
                and r.effect_kind == "pr_approval_publish"
                for r in extract_v6_record_markers(payload.get("body", ""))
            ):
                self.pull["base"]["sha"] = self.pr.base_sha = "c" * 40
            return response

        with patch.object(self.pr, "handle_app", side_effect=retarget_after_intent):
            _, outcome = self._verify(438)
        self.assertEqual(approvals, [])
        self.assertTrue(outcome["lease_released"], outcome)
        self.assertNotIn("approval_review_id", outcome)
        self.assertIn("v6_pr_base_mismatch", outcome["post_delivery_diagnostics"])
        proofs = [
            r
            for c in self.pr.comments
            for r in extract_v6_record_markers(c["body"])
            if isinstance(r, NonSubmissionProofRecord)
        ]
        self.assertEqual(
            [(r.proof_kind, r.http_status) for r in proofs],
            [("pre_dispatch_terminal_abort", None)],
        )

    def test_unsubmitted_native_review_id_cannot_confirm_an_approval(self) -> None:
        self._seed_review_envelope_and_thread(comments=())
        send = self.pr.handle_app

        def pending(call):
            status, headers, response = send(call)
            if (call.get("body") or {}).get("event") == "APPROVE":
                self.pr.reviews[-1]["state"] = "PENDING"
                response = {**response, "state": "PENDING"}
            return status, headers, response

        with patch.object(self.pr, "handle_app", side_effect=pending):
            rc, held = self._verify(416)
            self.assertEqual(rc, 1)
            self.assertIn(
                "approval_write_outcome_unverified", held["post_delivery_diagnostics"]
            )
            self.assertNotIn("approval_review_id", held)
            self._verify(417)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "PENDING"]
        )

    def test_published_siblings_survive_rename_and_individual_commands(self) -> None:
        old_head = "e" * 40
        old, new = "src/old.py", "src/new.py"
        advisory, required, decision = comments = (
            ReviewComment(old, 2, "Use a shorter heading.", effective_blocking=False),
            ReviewComment(old, 2, "Include the date.", effective_blocking=True),
            ReviewComment(
                old, 2, "Confirm the unit.", effective_blocking=False, needs_human=True
            ),
        )
        lifecycle = finding_lifecycle_for_comment(required).fingerprint
        self.assertEqual(
            {finding_lifecycle_for_comment(c).fingerprint for c in comments},
            {lifecycle},
        )
        self._seed_review_envelope_and_thread(comments=comments, review_head=old_head)
        patch_text = "@@ -40 +40 @@\n-old heading\n+new heading\n"
        diff = f"diff --git a/{old} b/{new}\nrename from {old}\nrename to {new}\n--- a/{old}\n+++ b/{new}\n{patch_text}"
        self.pr.native_review_diff = diff

        def read(call):
            if call["path"] == f"/repos/{self.slug}/compare/{old_head}...{HEAD_A}":
                return (
                    200,
                    {},
                    {
                        "status": "ahead",
                        "merge_base_commit": {"sha": old_head},
                        "files": [
                            {
                                "filename": new,
                                "previous_filename": old,
                                "status": "renamed",
                                "patch": patch_text,
                            }
                        ],
                    },
                )
            return self.pr.handle_wf(call)

        history = load_prior_finding_history(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            current_head_sha=HEAD_A,
            workflow_token_transport=_ScriptedTransport(read),
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_user_id=self.pr.reviews[-1]["user"]["id"],
        )
        self.assertEqual(history.source, "ledger")
        self.assertEqual(history.incremental_renames, {old: new})
        self.assertEqual(
            [
                (f.body, f.blocks_approval, f.needs_human, f.line)
                for f in history.prior_findings
            ],
            [(c.body, c.blocks_approval, c.needs_human, c.line) for c in comments],
        )
        ctx = self._fresh_context()
        batch = replace(ctx.planned_batches[0], paths=(new,), diff_text=diff)
        ctx = replace(
            ctx,
            planned_batches=(batch,),
            prior_head_sha=old_head,
            prior_findings=history.prior_findings,
            incremental_renames=history.incremental_renames,
            incremental_changed_paths=history.incremental_changed_paths,
            incremental_changed_lines=history.incremental_changed_lines,
            incremental_deleted_lines=history.incremental_deleted_lines,
            incremental_removed_paths=history.incremental_removed_paths,
        )
        ctx.service.review.return_value = ReviewResult(
            "Current review",
            (replace(advisory, path=new),),
            "fixture",
            review_status="complete",
        )
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=ctx,
        ):
            rc, fresh = self._invoke_cli("pull_request")
        self.assertEqual((rc, fresh["check_conclusion"]), (0, "failure"), fresh)
        self.assertNotIn("approval_review_id", fresh)
        request = ctx.service.review.call_args.args[0]
        for c in comments:
            self.assertIn(c.body, request.instructions)
        envelope = next(
            r.findings_payload[0]
            for row in self.pr.comments
            for r in extract_v6_record_markers(row["body"])
            if isinstance(r, UnresolvedResultRecord) and r.pr_head_sha == HEAD_A
        )
        self.assertEqual(
            [(r["path"], r["body"]) for r in envelope["carried_forward_findings"]],
            [(new, advisory.body), (new, required.body), (new, decision.body)],
        )
        ids = assign_finding_identifiers(
            finding_instance_fingerprint(replace(c, path=new)) for c in comments
        )
        required_id, decision_id = [
            ids[finding_instance_fingerprint(replace(c, path=new))]
            for c in (required, decision)
        ]
        body = self.pr.reviews[-1]["body"]
        fixes, decisions = body.split("### Carried-forward required decisions")
        self.assertIn(required_id, fixes.split("### Carried-forward required fixes")[1])
        self.assertIn(decision_id, decisions)
        self.source_comment.update(
            id=820, body=f"@reviewsensei override RS-{lifecycle[:6]}"
        )
        rc, ambiguous = self._invoke_cli("issue_comment")
        self.assertEqual(
            (rc, ambiguous["diagnostic"]), (0, "v6_disposition_target_ambiguous")
        )
        self.source_comment.update(id=821, body=f"@reviewsensei override {required_id}")
        rc, cleared = self._invoke_cli("issue_comment")
        self.assertEqual(
            (rc, cleared["check_conclusion"]), (0, "action_required"), cleared
        )
        self.assertNotIn("approval_review_id", cleared)
        rc, replay = self._verify(822)
        self.assertEqual(
            (rc, replay["model_calls_started"], replay["check_conclusion"]),
            (0, 0, "action_required"),
        )

    def test_status_uses_verified_old_path_for_historical_batch_output(self) -> None:
        old, new = "src/previous.py", "src/a.py"
        self.pr.native_review_diff = f"diff --git a/{old} b/{new}\nrename from {old}\nrename to {new}\n--- a/{old}\n+++ b/{new}\n@@ -2 +2 @@\n-old\n+new\n"
        plan = self._initial_review_plan()
        batch = plan.batches[0]
        saved = BatchOutputRecord(
            record_id="saved:rename",
            operation_id=plan.operation_id,
            batch_id=batch["batch_id"],
            plan_sha256=canonical_sha256(record_to_dict(plan)),
            hunk_ids_reviewed=tuple(batch["primary_hunk_ids"]),
            summary="Checked heading",
            provider="fixture",
            findings=tuple(
                {
                    "path": p,
                    "line": 2,
                    "side": "LEFT",
                    "body": text,
                    "blocking": True,
                    "effective_blocking": True,
                    "needs_human": False,
                }
                for p, text in (
                    (old, "Keep the original unit."),
                    ("src/unrelated.py", "Outside this batch."),
                )
            ),
        )
        for r in (plan, saved):
            self.pr.add_comment(format_v6_record_marker(r))
        rc, status = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, status)
        body = next(
            row["body"]
            for row in reversed(self.pr.comments)
            if "Open blocking findings" in row["body"]
        )
        self.assertIn("**Open blocking findings**: 1", body)
        self.assertIn(old, body)
        self.assertIn("Keep the original unit.", body)
        self.assertNotIn("Outside this batch.", body)

    def test_independent_body_targets_survive_partitioned_command_readback(
        self,
    ) -> None:
        findings = tuple(
            ReviewComment("report.txt", None, text, side="FILE", blocking=True)
            for text in ("Include the date.", "Keep the totals.", "Name the unit.")
        )
        instances = self._seed_review_envelope_and_thread(comments=findings)
        self.assertEqual(len(set(instances)), 3)
        self.assertEqual(self.pr.review_threads, [])
        (result,) = extract_v6_record_markers(self.pr.comments.pop(0)["body"])
        envelope = result.findings_payload[0]
        self.assertEqual(envelope["comments"], [])
        labels = assign_finding_identifiers(instances)
        self.assertEqual(len(set(labels.values())), 3)
        sections = envelope["review_body"].split("\n\n#### ")[1:]
        self.assertEqual(
            sections,
            [
                f"{labels[instance]}\n\n**report.txt**\n\n[required fix]\n\n{finding.body}"
                for finding, instance in zip(findings, instances)
            ],
        )
        self._append_partitioned_result(result)

        # A stored group decision from an older writer still round-trips, but
        # cannot clear any of these three independent obligations on replay.
        concerns = {finding_lifecycle_for_comment(c).fingerprint for c in findings}
        self.assertEqual(len(concerns), 1)
        concern = next(iter(concerns))
        legacy = MaintainerStateRecord(
            record_id="legacy-state",
            operation_id="legacy-command",
            pr_head_sha=HEAD_A,
            paused=False,
            actor="maintainer",
            updated_at="2026-01-01T00:00:00Z",
            dispositions=(
                {
                    "fingerprint": concern,
                    "action": "dismiss",
                    "reason": "Assessed earlier",
                    "actor": "maintainer",
                    "head_sha": HEAD_A,
                    "recorded_at": "2026-01-01T00:00:00Z",
                },
            ),
        )
        self.pr.add_comment(format_v6_record_marker(legacy), is_app=True)
        rc, held = self._verify(701)
        self.assertEqual(rc, 0, held)
        self.assertEqual(held["check_conclusion"], "failure")
        self.assertNotIn("approval_review_id", held)

        self.source_comment.update(
            id=702,
            body=f"@reviewsensei override {labels[instances[0]]} RS-{concern[:6]}",
        )
        rc, ambiguous = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, ambiguous)
        self.assertEqual(ambiguous["diagnostic"], "v6_disposition_target_ambiguous")
        state_records = [
            r
            for c in self.pr.comments
            for r in extract_v6_record_markers(c["body"], strict=False)
            if isinstance(r, MaintainerStateRecord)
        ]
        self.assertEqual(state_records, [legacy])

        self.source_comment.update(
            id=703, body=f"@reviewsensei override {labels[instances[0]]}"
        )
        rc, partial = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, partial)
        self.assertEqual(partial["check_conclusion"], "failure")
        self.assertNotIn("approval_review_id", partial)
        self.source_comment.update(id=704, body="@reviewsensei review status")
        self._invoke_cli("issue_comment")
        status = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "Open blocking findings" in c["body"]
        )
        self.assertIn("**Open blocking findings**: 2", status)
        for finding, instance in zip(findings[1:], instances[1:]):
            self.assertIn(f"`{labels[instance]}` report.txt — {finding.body}", status)
        self.assertIn("**Ambiguous historical dispositions**: 1", status)

        remaining = " ".join(labels[fp] for fp in instances[1:])
        self.source_comment.update(id=705, body=f"@reviewsensei override {remaining}")
        rc, complete = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, complete)
        self.assertEqual(complete["check_conclusion"], "success")
        self.assertEqual(complete["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(self.pr.reviews[-1]["commit_id"], HEAD_A)

    def test_status_preserves_ledger_order_across_partitioned_and_inline_results(
        self,
    ) -> None:
        finding = ReviewComment(
            "report.txt", 2, "Describe the interval.", blocking=False
        )
        self._seed_review_envelope_and_thread(comments=(finding,))
        (initial,) = extract_v6_record_markers(self.pr.comments.pop(0)["body"])
        self._append_partitioned_result(initial)
        envelope = record_to_dict(initial)["findings_payload"][0]
        envelope["findings"][0].update(effective_blocking=True, needs_human=True)
        result = replace(
            initial,
            operation_id="next",
            record_id="next-result",
            findings_payload=(envelope,),
            payload_sha256=canonical_sha256([envelope]),
        )
        self.pr.add_comment(format_v6_record_marker(result), is_app=True)
        self.source_comment.update(id=720, body="@reviewsensei review status")
        self._invoke_cli("issue_comment")
        status = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "<!-- reviewsensei:command-reply op=" in c["body"]
        )
        self.assertIn("Open blocking findings**: 1", status)
        self.assertIn("Open human-decision findings**: 1", status)
        self._append_partitioned_result(
            replace(initial, operation_id="last", record_id="last-result")
        )
        self.source_comment.update(id=721)
        self._invoke_cli("issue_comment")
        status = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "<!-- reviewsensei:command-reply op=" in c["body"]
        )
        self.assertIn("Open blocking findings**: 0", status)
        self.assertIn("Open human-decision findings**: 0", status)

    def test_current_disposition_matches_only_the_receipted_historical_inline(
        self,
    ) -> None:
        target, sibling = (
            ReviewComment("report.txt", 2, body, blocking=True)
            for body in ("Show the units.", "Show the totals.")
        )
        self._seed_review_envelope_and_thread(
            comments=(target, sibling),
            review_head="e" * 40,
            legacy_inline=True,
        )
        (instance,) = self._seed_review_envelope_and_thread(comments=(target,))
        historical, other, _ = self.pr.review_threads
        self.source_comment.update(
            id=710, body=f"@reviewsensei dismiss {instance} --reason Reviewed"
        )
        with patch.dict(historical, {"originalLine": 3}):
            rc, held = self._invoke_cli("issue_comment")
            self.assertEqual(rc, 0, held)
            self.assertEqual(held["check_conclusion"], "success")
            self.assertNotIn("approval_review_id", held)
            self.assertIn(
                "approval_thread_classification_unverified",
                held["post_delivery_diagnostics"],
            )
        rc, held = self._verify(711)
        self.assertEqual(rc, 0, held)
        self.assertNotIn("approval_review_id", held)
        self.assertIn(
            "approval_blocking_thread_open", held["post_delivery_diagnostics"]
        )
        # With the sibling independently resolved, the matching historical
        # thread is the only open thread left for the approval gate.
        with patch.dict(other, {"isResolved": True}):
            rc, verified = self._verify(712)
        self.assertEqual(rc, 0, verified)
        self.assertEqual(verified["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(self.pr.reviews[-1]["commit_id"], HEAD_A)

    def test_exact_disposition_clears_older_instance_absent_from_current_review(
        self,
    ) -> None:
        target, sibling = (
            ReviewComment("report.txt", 2, body, blocking=True)
            for body in ("Show the units.", "Show the totals.")
        )
        first, second = self._seed_review_envelope_and_thread(
            comments=(target, sibling), review_head="e" * 40, legacy_inline=True
        )
        self._seed_review_envelope_and_thread(comments=())

        def publish_dispositions(*instances: str) -> None:
            self.pr.add_comment(
                format_v6_record_marker(
                    MaintainerStateRecord(
                        record_id=f"maintainer-{len(instances)}",
                        operation_id=f"override-{len(instances)}",
                        pr_head_sha=HEAD_A,
                        paused=False,
                        actor="maintainer",
                        updated_at=f"2026-01-0{len(instances)}T00:00:00Z",
                        dispositions=tuple(
                            {
                                "fingerprint": instance,
                                "action": "dismiss",
                                "reason": "Reviewed",
                                "actor": "maintainer",
                                "head_sha": HEAD_A,
                                "recorded_at": "2026-01-01T00:00:00Z",
                            }
                            for instance in instances
                        ),
                    )
                ),
                is_app=True,
            )

        publish_dispositions(first)
        rc, held = self._verify(721)
        self.assertEqual(rc, 0, held)
        self.assertNotIn("approval_review_id", held)
        self.assertIn(
            "approval_blocking_thread_open", held["post_delivery_diagnostics"]
        )
        # The other blocking thread still counts until independently disposed.
        publish_dispositions(first, second)
        rc, verified = self._verify(722)
        self.assertEqual(rc, 0, verified)
        self.assertIn("approval_review_id", verified)
        self.assertEqual(verified["model_calls_started"], 0)
        self.assertEqual(verified["approval_review_id"], self.pr.reviews[-1]["id"])
        self.assertEqual(self.pr.reviews[-1]["commit_id"], HEAD_A)

    def test_instance_disposition_resolves_only_the_targeted_native_thread(
        self,
    ) -> None:
        comments = tuple(
            ReviewComment("src/a.py", 2, text, blocking=True)
            for text in ("Count the first row.", "Keep the last row.")
        )
        first, second = self._seed_review_envelope_and_thread(comments=comments)
        self.source_comment.update(
            id=706, body=f"@reviewsensei dismiss {second} --reason Accounted for"
        )
        rc, decided = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, decided)
        self.assertEqual(decided["resolved_thread_ids"], ["THREAD-2"])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertEqual(decided["check_conclusion"], "failure")
        self.assertNotIn("approval_review_id", decided)
        self.assertNotEqual(first, second)
        recorded = load_v6_maintainer_state(self.pr.comments, head_sha=HEAD_A)
        self.assertEqual([d.fingerprint for d in recorded.dispositions], [second])

    def test_replayed_receipt_uses_confirmed_review_for_all_three_effects(self) -> None:
        self._seed_review_envelope_and_thread(comments=())
        (receipt,) = extract_v6_record_markers(self.pr.comments[-1]["body"])
        finding = ReviewComment("units.txt", 2, "Show the units.", blocking=True)
        (instance,) = self._seed_review_envelope_and_thread(
            comments=(finding,), suffix="later"
        )
        decision = V6MaintainerDisposition(
            fingerprint=instance,
            action="dismiss",
            reason="Reviewed",
            actor="maintainer",
            head_sha=HEAD_A,
            recorded_at="2026-01-01T00:00:00Z",
        )
        outcome = run_v6_post_delivery(
            dual_client=DualCredentialGitHubClient(
                workflow_token_transport=_ScriptedTransport(self.pr.handle_wf),
                broker_app_transport=_ScriptedTransport(self.pr.handle_app),
            ),
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.PULL_REQUEST,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            capabilities=("review_publish", "check_publish", "thread_resolve"),
            outcome_status="completed",
            recovery_outcome=RecoveryCompleted(
                operation_id=receipt.operation_id,
                pr_head_sha=HEAD_A,
                receipt=receipt,
                github_effect_id=receipt.github_effect_id,
                reconciled_from_existing_effect=True,
                used_pr_resident_result=True,
                published_payloads=(),
            ),
            configuration=_load_trusted_configuration(self.tmp),
            expected_app_id=APP_ID,
            maintainer_state=V6MaintainerState(
                head_sha=HEAD_A, dispositions=(decision,)
            ),
            extra_resolved_fingerprints=(instance,),
            approval_writer=V6ApprovalWriter(1, 1, lambda *_: None),
        )
        self.assertEqual(outcome.resolved_thread_ids, ("THREAD-1",))
        self.assertEqual(outcome.check_conclusion, "success")
        self.assertEqual(outcome.approval_review_id, self.pr.reviews[-1]["id"])
        self.assertEqual(self.pr.reviews[-1]["state"], "APPROVED")

    def test_current_v2_thread_can_resolve_after_an_unreadable_instance_marker(
        self,
    ) -> None:
        comments = tuple(
            ReviewComment("units.txt", 2, text, blocking=True, needs_human=True)
            for text in ("Show the scale.", "Show the units.")
        )
        instances = self._seed_review_envelope_and_thread(comments=comments)
        first, second = (t["comments"]["nodes"][0] for t in self.pr.review_threads)
        for root, comment in zip((first, second), comments):
            _, _, group = root["body"].rsplit("\n\n", 2)
            self.assertIn("human=true", group)
            # Group-only v2 roots predate the styled and instance-marked writer.
            root["body"] = f"{comment.body}\n\n{group}"
        prose, group = first["body"].rsplit("\n\n", 1)
        first["body"] = (
            f"{prose}\n\n<!-- reviewsensei:instance:v1 incomplete -->\n\n{group}"
        )
        targets = " ".join(assign_finding_identifiers(instances).values())
        self.source_comment.update(id=726, body=f"@reviewsensei override {targets}")
        rc, outcome = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, outcome)
        self.assertEqual(outcome["resolved_thread_ids"], ["THREAD-2"])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertEqual(outcome["check_conclusion"], "success")
        self.assertNotIn("approval_review_id", outcome)
        self.assertEqual(
            outcome["post_delivery_diagnostics"].count(
                "thread_resolution_instance_unverified"
            ),
            1,
        )
        self.assertIn(
            "could not be matched to the individually assessed finding",
            (self.tmp / "summary").read_text(encoding="utf-8"),
        )

    def test_current_disposition_keeps_historical_marker_without_its_receipt_open(
        self,
    ) -> None:
        comment = ReviewComment("report.txt", 2, "Show the units.", blocking=True)
        old_head = "e" * 40
        self._seed_review_envelope_and_thread(comments=(comment,), review_head=old_head)
        (instance,) = self._seed_review_envelope_and_thread(comments=(comment,))
        self.pr.comments = [
            c for c in self.pr.comments if f"receipt:{old_head}" not in c["body"]
        ]
        self.source_comment.update(
            id=722, body=f"@reviewsensei dismiss {instance} --reason Reviewed"
        )
        rc, held = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, held)
        self.assertEqual(held["resolved_thread_ids"], ["THREAD-2"])
        self.assertNotIn("approval_review_id", held)
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        current = self.pr.review_threads[1]
        with (
            patch.dict(current, {"isResolved": False}),
            patch.dict(self.pr.review_threads[0], {"isResolved": True}),
            patch.dict(
                current["comments"]["nodes"][0], {"originalCommit": {"oid": old_head}}
            ),
        ):
            _, mismatch = self._verify(723)
            self.assertIn(
                "approval_thread_classification_unverified",
                mismatch["post_delivery_diagnostics"],
            )
            self.assertNotIn("approval_review_id", mismatch)

    def test_gap2_issue_and_inline_maintainer_commands_and_pause_gating(self) -> None:
        blocking_comment = ReviewComment(
            path="src/a.py",
            line=2,
            body="Missing explicit bounds check.",
            blocking=True,
            effective_blocking=True,
        )
        self._seed_review_envelope_and_thread(comments=(blocking_comment,))
        concern_fp = finding_lifecycle_for_comment(blocking_comment).fingerprint
        rs_id = assign_finding_identifiers([concern_fp])[concern_fp]

        # The verified pause and the later continue must both be read past page ten.
        self.pr.page_size = 1
        for i in range(10):
            self.pr.add_comment(f"Discussion message {i}", is_app=False)

        # 1. Pause via issue_comment persists MaintainerStateRecord(paused=True).
        self.source_comment = {
            **self.source_comment,
            "id": 201,
            "body": "@reviewsensei review pause",
        }
        rc_pause, out_pause = self._invoke_cli("issue_comment")
        self.assertEqual(rc_pause, 0, out_pause)
        self.assertEqual(out_pause["status"], "completed")
        self.assertTrue(out_pause["lease_released"])
        state = load_v6_maintainer_state(self.pr.comments, head_sha=HEAD_A)
        self.assertTrue(state.paused)

        # 2. Automatic pull_request event skips cleanly with exit code 0 while paused (zero acquire, zero model calls).
        acq_before = sum(
            1 for route, _ in self.store.calls if route == "/github/v6/lease/acquire"
        )
        rc_pr_paused, out_pr_paused = self._invoke_cli("pull_request")
        self.assertEqual(rc_pr_paused, 0, out_pr_paused)
        self.assertEqual(out_pr_paused["status"], "skipped")
        self.assertEqual(out_pr_paused["diagnostic"], "v6_paused_by_maintainer")
        self.assertEqual(out_pr_paused["model_calls_started"], 0)
        acq_after = sum(
            1 for route, _ in self.store.calls if route == "/github/v6/lease/acquire"
        )
        self.assertEqual(acq_before, acq_after)

        # 3. @reviewsensei verify while paused refuses to trigger a review.
        self.source_comment = {
            **self.source_comment,
            "id": 202,
            "body": "@reviewsensei verify",
        }
        rc_verify_paused, out_verify_paused = self._invoke_cli("issue_comment")
        self.assertEqual(rc_verify_paused, 0, out_verify_paused)
        self.assertEqual(out_verify_paused["status"], "completed")
        self.assertEqual(out_verify_paused["diagnostic"], "v6_paused_by_maintainer")
        self.assertTrue(out_verify_paused["lease_released"])
        latest_verify_reply = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "<!-- reviewsensei:command-reply op=" in c["body"]
        )
        self.assertIn("paused", latest_verify_reply.lower())

        # 4. @reviewsensei review status reports current paused & open finding state.
        self.source_comment = {
            **self.source_comment,
            "id": 203,
            "body": "@reviewsensei review status",
        }
        rc_status, out_status = self._invoke_cli("issue_comment")
        self.assertEqual(rc_status, 0, out_status)
        self.assertEqual(out_status["status"], "completed")
        latest_status_reply = next(
            c["body"]
            for c in reversed(self.pr.comments)
            if "<!-- reviewsensei:command-reply op=" in c["body"]
        )
        self.assertIn("Open blocking findings**: 1", latest_status_reply)

        # 5. @reviewsensei review continue unpauses; head already has complete review so no new review run.
        self.source_comment = {
            **self.source_comment,
            "id": 204,
            "body": "@reviewsensei review continue",
        }
        rc_cont, out_cont = self._invoke_cli("issue_comment")
        self.assertEqual(rc_cont, 0, out_cont)
        self.assertEqual(out_cont["status"], "completed")
        state_unpaused = load_v6_maintainer_state(self.pr.comments, head_sha=HEAD_A)
        self.assertFalse(state_unpaused.paused)

        # 6. Inline review comment maintainer command (`override RS-... acceptable risk`)
        # persists MaintainerStateRecord to PR issue comments, replies inline, resolves thread,
        # refreshes check run to success, and publishes APPROVE!
        self.source_comment = {
            **self.source_comment,
            "id": 205,
            "body": f"@reviewsensei override {rs_id} acceptable risk",
            "in_reply_to_id": 17,
        }
        before_inline = len(self.pr.reviews)
        rc_inline_ovr, out_inline_ovr = self._invoke_cli("pull_request_review_comment")
        self.assertEqual(rc_inline_ovr, 0, out_inline_ovr)
        self.assertEqual(out_inline_ovr["status"], "completed")
        self.assertTrue(out_inline_ovr["lease_released"])
        self.assertEqual(out_inline_ovr["check_conclusion"], "success")
        self.assertIsNotNone(out_inline_ovr["approval_review_id"])
        # An inline disposition reuses the prior review. Its thread reply
        # does not create a second marked COMMENTED review for recovery.
        self.assertEqual(
            [(r["id"], r["state"]) for r in self.pr.reviews[before_inline:]],
            [(out_inline_ovr["approval_review_id"], "APPROVED")],
        )
        self.assertEqual(out_inline_ovr["resolved_thread_ids"], ["THREAD-1"])
        self.assertTrue(self.pr.review_threads[0]["isResolved"])
        self.assertTrue(
            any(
                "Recorded human disposition" in rc["body"]
                for rc in self.pr.review_comments
            )
        )
        self.assertEqual(self.pr.reviews[-1]["state"], "APPROVED")

        # Verify the inline command reply also persisted its durable intent and receipt.
        inline_op = f"v6:{REPO_ID}:{PR_NUMBER}:command:205"
        inline_reply_comment = next(
            rc
            for rc in self.pr.review_comments
            if "Recorded human disposition" in rc["body"]
        )
        inline_markers = [
            r
            for c in self.pr.comments
            for r in extract_v6_record_markers(c["body"])
            if getattr(r, "operation_id", None) == inline_op
        ]
        (inline_intent,) = [
            r for r in inline_markers if isinstance(r, WriteIntentRecord)
        ]
        (inline_receipt,) = [
            r for r in inline_markers if isinstance(r, CompletionReceiptRecord)
        ]
        self.assertEqual(inline_intent.effect_kind, "inline_reply")
        self.assertEqual(
            inline_intent.target_location,
            f"/repos/{self.slug}/pulls/{PR_NUMBER}/comments/17/replies",
        )
        self.assertEqual(
            inline_intent.target_digest,
            canonical_sha256({"body": inline_reply_comment["body"]}),
        )
        self.assertEqual(inline_receipt.payload_sha256, inline_intent.payload_sha256)
        self.assertEqual(inline_receipt.github_effect_id, inline_reply_comment["id"])

        # 7. Unauthorized actor is rejected before acquiring write lease.
        self.actor_permission = "read"
        self.source_comment = {
            **self.source_comment,
            "id": 206,
            "body": "@reviewsensei review pause",
        }
        acq_before_unauth = sum(
            1 for route, _ in self.store.calls if route == "/github/v6/lease/acquire"
        )
        rc, denied = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 1)
        self.assertIn("v6_rescan_permission_unverified", denied["stderr"])
        acq_after_unauth = sum(
            1 for route, _ in self.store.calls if route == "/github/v6/lease/acquire"
        )
        self.assertEqual(acq_before_unauth, acq_after_unauth)
        self.actor_permission = "write"

        # 8. Direct runner invocation with unauthorized author_association returns v6_unauthorized_maintainer_command.
        fresh_pr = _SimulatedPRSurface(
            head_sha=HEAD_A, enable_v6_post_delivery_graphql=True
        )
        fresh_store = _SimulatedCoordinatorStore(clock=lambda: self.now, pr=fresh_pr)
        fresh_coord = V6CoordinatorClient(
            base_url="https://coordinator.invalid",
            oidc_token_provider=lambda: "fixture",
            opener=fresh_store.opener,
            clock=lambda: self.now,
        )
        self.source_comment = {
            **self.source_comment,
            "id": 207,
            "body": "@reviewsensei review pause",
            "author_association": "MEMBER",
        }
        unauth_payload = self._event("issue_comment")
        op_cmd = resolve_workflow_event(
            event=GitHubEventKind.ISSUE_COMMENT,
            payload=unauth_payload,
            repository=self.slug,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            expected_head=HEAD_A,
            ref="refs/heads/main",
            http=self.http,
            token="fixture",
        )
        from dataclasses import replace as dc_replace

        op_unauth_assoc = dc_replace(op_cmd, command_actor_association="NONE")
        direct_out = run_v6_pilot(
            V6PilotRunConfig(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id=f"v6:{REPO_ID}:{PR_NUMBER}:command:207",
                event=GitHubEventKind.ISSUE_COMMENT,
                capabilities=(
                    "issue_reply",
                    "review_publish",
                    "check_publish",
                    "thread_resolve",
                ),
                effect_kind="command",
                effect_endpoint_id="command",
                run_id=5002,
                workflow_operation=op_unauth_assoc,
                policy_root=self.tmp,
                expected_app_id=APP_ID,
            ),
            coordinator=fresh_coord,
            workflow_token_transport=_ScriptedTransport(fresh_pr.handle_wf),
            app_transport_factory=lambda _g: _ScriptedTransport(fresh_pr.handle_app),
            clock=lambda: self.now,
            sleeper=lambda _s: None,
        )
        self.assertEqual(direct_out.status, "completed", direct_out.to_dict())
        self.assertEqual(direct_out.diagnostic, "v6_unauthorized_maintainer_command")
        self.assertFalse(
            load_v6_maintainer_state(fresh_pr.comments, head_sha=HEAD_A).paused
        )

    def test_command_reply_reconciles_lost_receipt_without_duplicate_post(
        self,
    ) -> None:
        self._seed_review_envelope_and_thread(
            comments=(ReviewComment("src/a.py", 2, "Needs guard.", blocking=True),)
        )
        for event, comment_id, body, is_inline in (
            ("issue_comment", 881, "@reviewsensei review status", False),
            (
                "pull_request_review_comment",
                882,
                "@reviewsensei review status",
                True,
            ),
        ):
            with self.subTest(event=event):
                op_id = f"v6:{REPO_ID}:{PR_NUMBER}:command:{comment_id}"
                self.source_comment = {
                    **self.source_comment,
                    "id": comment_id,
                    "body": body,
                    "in_reply_to_id": 17 if is_inline else None,
                }
                orig_handle_app = self.pr.handle_app
                dropped_receipt = False

                def drop_first_receipt(call: dict[str, Any]):
                    nonlocal dropped_receipt
                    if (
                        not dropped_receipt
                        and call["method"] == "POST"
                        and call["path"]
                        == f"/repos/{self.slug}/issues/{PR_NUMBER}/comments"
                        and isinstance(call.get("body"), Mapping)
                        and '"schema":"reviewsensei:v6:receipt:v1"'
                        in str(call["body"].get("body", ""))
                        and op_id in str(call["body"].get("body", ""))
                    ):
                        dropped_receipt = True
                        raise ConnectionError("lost receipt post")
                    status, headers, payload = orig_handle_app(call)
                    if (
                        is_inline
                        and call["method"] == "POST"
                        and call["path"].endswith("/comments/17/replies")
                        and status == 201
                        and isinstance(payload, Mapping)
                    ):
                        # Mirror GitHub's pulls/{pr}/comments REST surface omitting performed_via_github_app.
                        stripped = dict(payload)
                        stripped.pop("performed_via_github_app", None)
                        self.pr.review_comments[-1].pop(
                            "performed_via_github_app", None
                        )
                        return status, headers, stripped
                    return status, headers, payload

                with patch.object(
                    self.pr, "handle_app", side_effect=drop_first_receipt
                ):
                    rc1, out1 = self._invoke_cli(event)
                self.assertNotEqual(rc1, 0, out1)
                self.assertEqual(out1["status"], "hold", out1)
                self.assertEqual(out1["diagnostic"], "v6_ledger_write_unconfirmed")
                self.assertTrue(dropped_receipt)

                replies_after_first = [
                    r
                    for r in (
                        self.pr.review_comments if is_inline else self.pr.comments
                    )
                    if f"<!-- reviewsensei:command-reply op={op_id} -->"
                    in str(r.get("body", ""))
                ]
                self.assertEqual(len(replies_after_first), 1)
                first_reply_id = replies_after_first[0]["id"]

                # Retry reconciles the already-landed reply and persists its receipt without re-posting.
                self.pr.run_status = "completed"
                rc2, out2 = self._invoke_cli(event)
                self.assertEqual(rc2, 0, out2)
                self.assertEqual(out2["status"], "completed", out2)
                self.assertTrue(out2["lease_released"])

                replies_after_retry = [
                    r
                    for r in (
                        self.pr.review_comments if is_inline else self.pr.comments
                    )
                    if f"<!-- reviewsensei:command-reply op={op_id} -->"
                    in str(r.get("body", ""))
                ]
                self.assertEqual(len(replies_after_retry), 1)
                self.assertEqual(replies_after_retry[0]["id"], first_reply_id)

                records = [
                    r
                    for c in self.pr.comments
                    for r in extract_v6_record_markers(c["body"])
                    if getattr(r, "operation_id", None) == op_id
                ]
                intents = [r for r in records if isinstance(r, WriteIntentRecord)]
                receipts = [
                    r for r in records if isinstance(r, CompletionReceiptRecord)
                ]
                self.assertEqual(len(intents), 1)
                self.assertEqual(len(receipts), 1)
                self.assertEqual(receipts[0].github_effect_id, first_reply_id)
                self.assertEqual(receipts[0].payload_sha256, intents[0].payload_sha256)

    def test_command_reply_reuses_stored_receipt_after_lost_response(self) -> None:
        self._seed_review_envelope_and_thread(
            comments=(ReviewComment("src/a.py", 2, "Needs guard.", blocking=True),)
        )
        comment_id = 883
        op_id = f"v6:{REPO_ID}:{PR_NUMBER}:command:{comment_id}"
        self.source_comment = {
            **self.source_comment,
            "id": comment_id,
            "body": "@reviewsensei review status",
            "in_reply_to_id": None,
        }
        orig_handle_app = self.pr.handle_app
        dropped_after_store = False
        reply_posts = 0
        receipt_posts = 0

        def store_then_drop_receipt(call: dict[str, Any]):
            nonlocal dropped_after_store, reply_posts, receipt_posts
            body_text = (
                str(call["body"].get("body", ""))
                if isinstance(call.get("body"), Mapping)
                else ""
            )
            is_receipt_post = (
                call["method"] == "POST"
                and call["path"] == f"/repos/{self.slug}/issues/{PR_NUMBER}/comments"
                and '"schema":"reviewsensei:v6:receipt:v1"' in body_text
                and op_id in body_text
            )
            is_reply_post = (
                call["method"] == "POST"
                and call["path"] == f"/repos/{self.slug}/issues/{PR_NUMBER}/comments"
                and f"<!-- reviewsensei:command-reply op={op_id} -->" in body_text
            )
            if is_reply_post:
                reply_posts += 1
            if is_receipt_post:
                receipt_posts += 1
            status, headers, payload = orig_handle_app(call)
            if is_receipt_post and not dropped_after_store and status == 201:
                dropped_after_store = True
                raise ConnectionError("receipt response lost after GitHub stored it")
            return status, headers, payload

        with patch.object(self.pr, "handle_app", side_effect=store_then_drop_receipt):
            rc1, out1 = self._invoke_cli("issue_comment")
        self.assertEqual(rc1, 0, out1)
        self.assertEqual(out1["status"], "completed", out1)
        self.assertTrue(dropped_after_store)
        self.assertEqual((reply_posts, receipt_posts), (1, 1))

        stored_receipt_ids = [
            c["id"]
            for c in self.pr.comments
            if any(
                isinstance(r, CompletionReceiptRecord) and r.operation_id == op_id
                for r in extract_v6_record_markers(c["body"])
            )
        ]
        stored_reply_ids = [
            c["id"]
            for c in self.pr.comments
            if f"<!-- reviewsensei:command-reply op={op_id} -->" in c["body"]
        ]
        self.assertEqual(len(stored_receipt_ids), 1)
        self.assertEqual(len(stored_reply_ids), 1)

        # Retry must reuse the stored receipt and reply with zero additional POSTs.
        with patch.object(self.pr, "handle_app", side_effect=store_then_drop_receipt):
            rc2, out2 = self._invoke_cli("issue_comment")
        self.assertEqual(rc2, 0, out2)
        self.assertEqual(out2["status"], "completed", out2)
        self.assertTrue(out2["lease_released"])
        self.assertEqual((reply_posts, receipt_posts), (1, 1))
        self.assertEqual(
            [
                c["id"]
                for c in self.pr.comments
                if any(
                    isinstance(r, CompletionReceiptRecord) and r.operation_id == op_id
                    for r in extract_v6_record_markers(c["body"])
                )
            ],
            stored_receipt_ids,
        )
        self.assertEqual(
            [
                c["id"]
                for c in self.pr.comments
                if f"<!-- reviewsensei:command-reply op={op_id} -->" in c["body"]
            ],
            stored_reply_ids,
        )

    def test_command_reply_holds_on_legacy_unreceipted_ack_and_mixed_state(
        self,
    ) -> None:
        self._seed_review_envelope_and_thread(
            comments=(ReviewComment("src/a.py", 2, "Needs guard.", blocking=True),)
        )
        # 1. RS-E5BE9D: legacy App-authored ack marker with no intent/receipt must HOLD, not complete or repost.
        legacy_id = 884
        legacy_op = f"v6:{REPO_ID}:{PR_NUMBER}:command:{legacy_id}"
        self.pr.add_comment(
            f"Recorded.\n\n<!-- reviewsensei:command-reply op={legacy_op} -->",
            is_app=True,
        )
        self.source_comment = {
            **self.source_comment,
            "id": legacy_id,
            "body": "@reviewsensei review status",
            "in_reply_to_id": None,
        }
        before_comments = len(self.pr.comments)
        rc_legacy, out_legacy = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc_legacy, 0, out_legacy)
        self.assertEqual(out_legacy["status"], "hold", out_legacy)
        self.assertEqual(out_legacy["diagnostic"], "ambiguous_write_outcome")
        self.assertFalse(out_legacy["lease_released"])
        # No duplicate ack comment was posted.
        self.assertEqual(
            sum(
                1
                for c in self.pr.comments[before_comments:]
                if f"<!-- reviewsensei:command-reply op={legacy_op} -->" in c["body"]
            ),
            0,
        )

        # 2. RS-E6FB9F: mixed state (one matched receipt + one unreconciled intent under different writer epochs) must HOLD before any reply mutation.
        from review_sensei_github.v6_pilot_runner import V6PilotRunner
        from review_sensei_github.v6_recovery_engine import RecoveryRequest

        mixed_pr = _SimulatedPRSurface(
            head_sha=HEAD_A, enable_v6_post_delivery_graphql=True
        )
        mixed_id = 885
        mixed_op = f"v6:{REPO_ID}:{PR_NUMBER}:command:{mixed_id}"
        target = f"/repos/{self.slug}/issues/{PR_NUMBER}/comments"
        digest1 = canonical_sha256({"body": "first"})
        mixed_pr.add_comment(
            format_v6_record_comment(
                WriteIntentRecord(
                    record_id=f"intent:{mixed_op}:1",
                    operation_id=mixed_op,
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind="issue_reply",
                    payload_sha256=digest1,
                    target_digest=digest1,
                    generation=1,
                    target_location=target,
                )
            ),
            is_app=True,
        )
        mixed_pr.add_comment(
            format_v6_record_comment(
                CompletionReceiptRecord(
                    record_id=f"receipt:{mixed_op}:1",
                    operation_id=mixed_op,
                    writer_epoch=1,
                    github_effect_id=9001,
                    payload_sha256=digest1,
                    completed_at="2026-11-29T00:00:00Z",
                )
            ),
            is_app=True,
        )
        mixed_pr.add_comment(
            format_v6_record_comment(
                WriteIntentRecord(
                    record_id=f"intent:{mixed_op}:2",
                    operation_id=mixed_op,
                    writer_epoch=2,
                    pr_head_sha=HEAD_A,
                    effect_kind="issue_reply",
                    payload_sha256=digest1,
                    target_digest=digest1,
                    generation=2,
                    target_location=target,
                )
            ),
            is_app=True,
        )
        mixed_mutations: list[tuple[str, str]] = []
        orig_mixed_app = mixed_pr.handle_app

        def track_mixed_app(call: dict[str, Any]):
            if call["method"] == "POST":
                mixed_mutations.append((call["method"], call["path"]))
            return orig_mixed_app(call)

        mixed_op_obj = WorkflowOperation(
            head_sha=HEAD_A,
            operation="command",
            verify=lambda: None,
            source_id=mixed_id,
            command_kind="issue",
            command_body="@reviewsensei review status",
            command_actor="maintainer",
            command_actor_association="OWNER",
            command_actor_user_type="User",
        )
        mixed_cfg = V6PilotRunConfig(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id=mixed_op,
            event=GitHubEventKind.ISSUE_COMMENT,
            capabilities=("issue_reply",),
            effect_kind="command",
            effect_endpoint_id="command",
            run_id=5099,
            workflow_operation=mixed_op_obj,
            policy_root=self.tmp,
            expected_app_id=APP_ID,
        )
        mixed_client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(mixed_pr.handle_wf),
            broker_app_transport=_ScriptedTransport(track_mixed_app),
        )
        ownership = SimpleNamespace(
            writer_epoch=2,
            pr_head_sha=HEAD_A,
            operation_id=mixed_op,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
        )
        mixed_grant = SimpleNamespace(
            generation=2,
            lease_epoch=2,
            to_ownership_proof=Mock(return_value=ownership),
        )
        mixed_req = RecoveryRequest(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            operation_id=mixed_op,
            ownership_proof=ownership,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=mixed_cfg.visibility,
            granted_scopes=mixed_cfg.granted_scopes,
        )
        mixed_engine = Mock()
        mixed_runner = V6PilotRunner(
            coordinator=Mock(),
            workflow_token_transport=_ScriptedTransport(mixed_pr.handle_wf),
            clock=lambda: self.now,
        )
        mixed_res = mixed_runner._execute_maintainer_command(
            config=mixed_cfg,
            grant=mixed_grant,
            dual_client=mixed_client,
            engine=mixed_engine,
            request=mixed_req,
            expected_app_id=APP_ID,
            current_binding=Mock(),
            configuration=_load_trusted_configuration(self.tmp),
            owner_comment_id=99,
        )
        self.assertEqual(mixed_res[1], "hold", mixed_res)
        self.assertEqual(mixed_res[2], "ambiguous_write_outcome")
        self.assertFalse(mixed_res[5])
        self.assertEqual(mixed_mutations, [])
        mixed_engine._post_publication_record.assert_not_called()
        mixed_engine._reconcile_effect_surface.assert_not_called()
        mixed_engine._persist_completion_receipt.assert_not_called()

    def test_command_reply_holds_on_legacy_inline_reply_without_app_metadata(
        self,
    ) -> None:
        self._seed_review_envelope_and_thread(
            comments=(ReviewComment("src/a.py", 2, "Needs guard.", blocking=True),)
        )
        # 1. Bot identity matches configured/owner-marker bot actor with performed_via_github_app omitted.
        legacy_id = 886
        legacy_op = f"v6:{REPO_ID}:{PR_NUMBER}:command:{legacy_id}"
        self.pr.review_comments.append(
            {
                "id": 9886,
                "in_reply_to_id": 17,
                "pull_request_review_id": 1001,
                "commit_id": HEAD_A,
                "pull_request_url": f"https://api.github.com/repos/{self.slug}/pulls/{PR_NUMBER}",
                "body": f"Recorded.\n\n<!-- reviewsensei:command-reply op={legacy_op} -->",
                "user": dict(self.pr.comments[0]["user"]),
            }
        )
        self.source_comment = {
            **self.source_comment,
            "id": legacy_id,
            "body": "@reviewsensei review status",
            "in_reply_to_id": 17,
        }
        before_inline = len(self.pr.review_comments)
        rc, out = self._invoke_cli("pull_request_review_comment")
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(out["status"], "hold", out)
        self.assertEqual(out["diagnostic"], "ambiguous_write_outcome")
        self.assertFalse(out["lease_released"])
        self.assertEqual(len(self.pr.review_comments), before_inline)

        # 2. Authorship cannot be established (no app metadata, no trusted bot identity) for
        # a plausible marker+parent match -> still hold rather than repost.
        from review_sensei_github.v6_pilot_runner import V6PilotRunner
        from review_sensei_github.v6_recovery_engine import RecoveryRequest

        unknown_pr = _SimulatedPRSurface(
            head_sha=HEAD_A, enable_v6_post_delivery_graphql=True
        )
        unk_id = 887
        unk_op = f"v6:{REPO_ID}:{PR_NUMBER}:command:{unk_id}"
        unknown_pr.review_comments.append(
            {
                "id": 9887,
                "in_reply_to_id": 17,
                "pull_request_review_id": 1002,
                "commit_id": HEAD_A,
                "pull_request_url": f"https://api.github.com/repos/{self.slug}/pulls/{PR_NUMBER}",
                "body": f"Recorded.\n\n<!-- reviewsensei:command-reply op={unk_op} -->",
                "user": {"id": 999999, "login": "unknown[bot]", "type": "Bot"},
            }
        )
        unk_mutations: list[tuple[str, str]] = []
        orig_unk_app = unknown_pr.handle_app

        def track_unk_app(call: dict[str, Any]):
            if call["method"] == "POST":
                unk_mutations.append((call["method"], call["path"]))
            return orig_unk_app(call)

        unk_op_obj = WorkflowOperation(
            head_sha=HEAD_A,
            operation="command",
            verify=lambda: None,
            source_id=unk_id,
            root_id=17,
            command_kind="inline",
            command_body="@reviewsensei review status",
            command_actor="maintainer",
            command_actor_association="OWNER",
            command_actor_user_type="User",
        )
        unk_cfg = V6PilotRunConfig(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            operation_id=unk_op,
            event=GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT,
            capabilities=("inline_reply",),
            effect_kind="command",
            effect_endpoint_id="command",
            run_id=5100,
            workflow_operation=unk_op_obj,
            policy_root=self.tmp,
            expected_app_id=APP_ID,
        )
        unk_client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(unknown_pr.handle_wf),
            broker_app_transport=_ScriptedTransport(track_unk_app),
        )
        ownership = SimpleNamespace(
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            operation_id=unk_op,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
        )
        unk_res = V6PilotRunner(
            coordinator=Mock(),
            workflow_token_transport=_ScriptedTransport(unknown_pr.handle_wf),
            clock=lambda: self.now,
        )._execute_maintainer_command(
            config=unk_cfg,
            grant=SimpleNamespace(
                generation=1,
                lease_epoch=1,
                to_ownership_proof=Mock(return_value=ownership),
            ),
            dual_client=unk_client,
            engine=Mock(),
            request=RecoveryRequest(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id=unk_op,
                ownership_proof=ownership,
                event=GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT,
                visibility=unk_cfg.visibility,
                granted_scopes=unk_cfg.granted_scopes,
            ),
            expected_app_id=APP_ID,
            current_binding=Mock(),
            configuration=_load_trusted_configuration(self.tmp),
            owner_comment_id=99,
        )
        self.assertEqual(unk_res[1], "hold", unk_res)
        self.assertEqual(unk_res[2], "ambiguous_write_outcome")
        self.assertFalse(unk_res[5])
        self.assertEqual(unk_mutations, [])

    def test_command_reply_holds_on_intent_head_kind_or_target_mismatch(self) -> None:
        from review_sensei_github.v6_pilot_runner import V6PilotRunner
        from review_sensei_github.v6_recovery_engine import RecoveryRequest

        other_head = "b" * 40
        issue_target = f"/repos/{self.slug}/issues/{PR_NUMBER}/comments"
        other_target = f"/repos/{self.slug}/issues/{PR_NUMBER + 1}/comments"
        for branch in ("matched_receipt", "unreconciled_intent"):
            for mismatch in ("head", "kind", "target"):
                with self.subTest(branch=branch, mismatch=mismatch):
                    pr = _SimulatedPRSurface(
                        head_sha=HEAD_A, enable_v6_post_delivery_graphql=True
                    )
                    cid = 890
                    op_id = f"v6:{REPO_ID}:{PR_NUMBER}:command:{cid}"
                    digest = canonical_sha256({"body": f"{branch}-{mismatch}"})
                    intent = WriteIntentRecord(
                        record_id=f"intent:{op_id}:1",
                        operation_id=op_id,
                        writer_epoch=1,
                        pr_head_sha=other_head if mismatch == "head" else HEAD_A,
                        effect_kind="inline_reply"
                        if mismatch == "kind"
                        else "issue_reply",
                        payload_sha256=digest,
                        target_digest=digest,
                        generation=1,
                        target_location=other_target
                        if mismatch == "target"
                        else issue_target,
                    )
                    pr.add_comment(format_v6_record_comment(intent), is_app=True)
                    if branch == "matched_receipt":
                        pr.add_comment(
                            format_v6_record_comment(
                                CompletionReceiptRecord(
                                    record_id=f"receipt:{op_id}:1",
                                    operation_id=op_id,
                                    writer_epoch=1,
                                    github_effect_id=9890,
                                    payload_sha256=digest,
                                    completed_at="2026-11-29T00:00:00Z",
                                )
                            ),
                            is_app=True,
                        )
                    mutations: list[tuple[str, str]] = []
                    orig_app = pr.handle_app

                    def track_app(
                        call: dict[str, Any],
                        _orig=orig_app,
                        _mutations=mutations,
                    ):
                        if call["method"] == "POST":
                            _mutations.append((call["method"], call["path"]))
                        return _orig(call)

                    op_obj = WorkflowOperation(
                        head_sha=HEAD_A,
                        operation="command",
                        verify=lambda: None,
                        source_id=cid,
                        command_kind="issue",
                        command_body="@reviewsensei review status",
                        command_actor="maintainer",
                        command_actor_association="OWNER",
                        command_actor_user_type="User",
                    )
                    cfg = V6PilotRunConfig(
                        owner=OWNER,
                        repo=REPO,
                        repository_id=REPO_ID,
                        pull_request=PR_NUMBER,
                        head_sha=HEAD_A,
                        operation_id=op_id,
                        event=GitHubEventKind.ISSUE_COMMENT,
                        capabilities=("issue_reply",),
                        effect_kind="command",
                        effect_endpoint_id="command",
                        run_id=5101,
                        workflow_operation=op_obj,
                        policy_root=self.tmp,
                        expected_app_id=APP_ID,
                    )
                    ownership = SimpleNamespace(
                        writer_epoch=1,
                        pr_head_sha=HEAD_A,
                        operation_id=op_id,
                        repository_id=REPO_ID,
                        pull_request=PR_NUMBER,
                    )
                    engine = Mock()
                    res = V6PilotRunner(
                        coordinator=Mock(),
                        workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                        clock=lambda: self.now,
                    )._execute_maintainer_command(
                        config=cfg,
                        grant=SimpleNamespace(
                            generation=1,
                            lease_epoch=1,
                            to_ownership_proof=Mock(return_value=ownership),
                        ),
                        dual_client=DualCredentialGitHubClient(
                            workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                            broker_app_transport=_ScriptedTransport(track_app),
                        ),
                        engine=engine,
                        request=RecoveryRequest(
                            owner=OWNER,
                            repo=REPO,
                            repository_id=REPO_ID,
                            pull_request=PR_NUMBER,
                            operation_id=op_id,
                            ownership_proof=ownership,
                            event=GitHubEventKind.ISSUE_COMMENT,
                            visibility=cfg.visibility,
                            granted_scopes=cfg.granted_scopes,
                        ),
                        expected_app_id=APP_ID,
                        current_binding=Mock(),
                        configuration=_load_trusted_configuration(self.tmp),
                        owner_comment_id=99,
                    )
                    self.assertEqual(res[1], "hold", res)
                    self.assertEqual(res[2], "ambiguous_write_outcome")
                    self.assertFalse(res[5])
                    self.assertEqual(mutations, [])
                    engine._reconcile_effect_surface.assert_not_called()
                    engine._post_publication_record.assert_not_called()
                    engine._persist_completion_receipt.assert_not_called()

    def test_command_reply_holds_on_pending_intent_with_legacy_ack(self) -> None:
        from review_sensei_github.v6_pilot_runner import V6PilotRunner
        from review_sensei_github.v6_recovery_engine import RecoveryRequest

        for event, effect_kind, is_inline in (
            (GitHubEventKind.ISSUE_COMMENT, "issue_reply", False),
            (GitHubEventKind.PULL_REQUEST_REVIEW_COMMENT, "inline_reply", True),
        ):
            with self.subTest(effect_kind=effect_kind):
                pr = _SimulatedPRSurface(
                    head_sha=HEAD_A, enable_v6_post_delivery_graphql=True
                )
                cid = 895 if not is_inline else 896
                op_id = f"v6:{REPO_ID}:{PR_NUMBER}:command:{cid}"
                target = (
                    f"/repos/{self.slug}/pulls/{PR_NUMBER}/comments/17/replies"
                    if is_inline
                    else f"/repos/{self.slug}/issues/{PR_NUMBER}/comments"
                )
                # Seed a pending intent (epoch 1) AND a legacy-only ack (no v6 effect tag).
                digest = canonical_sha256({"body": "pending-plus-legacy"})
                intent = WriteIntentRecord(
                    record_id=f"intent:{op_id}:1",
                    operation_id=op_id,
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    effect_kind=effect_kind,
                    payload_sha256=digest,
                    target_digest=digest,
                    generation=1,
                    target_location=target,
                )
                pr.add_comment(format_v6_record_comment(intent), is_app=True)
                if is_inline:
                    # Omit performed_via_github_app to mirror GitHub's pulls/{pr}/comments surface.
                    pr.review_comments.append(
                        {
                            "id": 9896,
                            "in_reply_to_id": 17,
                            "pull_request_review_id": 1001,
                            "commit_id": HEAD_A,
                            "pull_request_url": f"https://api.github.com/repos/{self.slug}/pulls/{PR_NUMBER}",
                            "body": f"Recorded.\n\n<!-- reviewsensei:command-reply op={op_id} -->",
                            "user": dict(pr.comments[0]["user"]),
                        }
                    )
                else:
                    pr.add_comment(
                        f"Recorded.\n\n<!-- reviewsensei:command-reply op={op_id} -->",
                        is_app=True,
                    )
                mutations: list[tuple[str, str]] = []
                orig_app = pr.handle_app

                def track_app(
                    call: dict[str, Any], _orig=orig_app, _mutations=mutations
                ):
                    if call["method"] == "POST":
                        _mutations.append((call["method"], call["path"]))
                    return _orig(call)

                op_obj = WorkflowOperation(
                    head_sha=HEAD_A,
                    operation="command",
                    verify=lambda: None,
                    source_id=cid,
                    root_id=17 if is_inline else None,
                    command_kind="inline" if is_inline else "issue",
                    command_body="@reviewsensei review status",
                    command_actor="maintainer",
                    command_actor_association="OWNER",
                    command_actor_user_type="User",
                )
                cfg = V6PilotRunConfig(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    head_sha=HEAD_A,
                    operation_id=op_id,
                    event=event,
                    capabilities=(effect_kind,),
                    effect_kind="command",
                    effect_endpoint_id="command",
                    run_id=5102,
                    workflow_operation=op_obj,
                    policy_root=self.tmp,
                    expected_app_id=APP_ID,
                )
                ownership = SimpleNamespace(
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    operation_id=op_id,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                )
                engine = Mock()
                # v6 effect scan finds nothing because the ack has no v6 effect tag.
                engine._reconcile_effect_surface.return_value = (True, False, None, 1)
                res = V6PilotRunner(
                    coordinator=Mock(),
                    workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                    clock=lambda: self.now,
                )._execute_maintainer_command(
                    config=cfg,
                    grant=SimpleNamespace(
                        generation=1,
                        lease_epoch=1,
                        to_ownership_proof=Mock(return_value=ownership),
                    ),
                    dual_client=DualCredentialGitHubClient(
                        workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                        broker_app_transport=_ScriptedTransport(track_app),
                    ),
                    engine=engine,
                    request=RecoveryRequest(
                        owner=OWNER,
                        repo=REPO,
                        repository_id=REPO_ID,
                        pull_request=PR_NUMBER,
                        operation_id=op_id,
                        ownership_proof=ownership,
                        event=event,
                        visibility=cfg.visibility,
                        granted_scopes=cfg.granted_scopes,
                    ),
                    expected_app_id=APP_ID,
                    current_binding=Mock(),
                    configuration=_load_trusted_configuration(self.tmp),
                    owner_comment_id=99,
                )
                self.assertEqual(res[1], "hold", res)
                self.assertEqual(res[2], "ambiguous_write_outcome")
                self.assertFalse(res[5])
                self.assertEqual(mutations, [])
                engine._post_publication_record.assert_not_called()
                engine._persist_completion_receipt.assert_not_called()

    def test_command_reply_recovers_or_holds_on_missing_comment_ids(self) -> None:
        from review_sensei_github.v6_pilot_runner import V6PilotRunner
        from review_sensei_github.v6_recovery_engine import RecoveryRequest

        def run_case(*, include_intent_on_pr: bool):
            pr = _SimulatedPRSurface(
                head_sha=HEAD_A, enable_v6_post_delivery_graphql=True
            )
            cid = 897 if include_intent_on_pr else 898
            op_id = f"v6:{REPO_ID}:{PR_NUMBER}:command:{cid}"
            op_obj = WorkflowOperation(
                head_sha=HEAD_A,
                operation="command",
                verify=lambda: None,
                source_id=cid,
                command_kind="issue",
                command_body="@reviewsensei review status",
                command_actor="maintainer",
                command_actor_association="OWNER",
                command_actor_user_type="User",
            )
            cfg = V6PilotRunConfig(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
                operation_id=op_id,
                event=GitHubEventKind.ISSUE_COMMENT,
                capabilities=("issue_reply",),
                effect_kind="command",
                effect_endpoint_id="command",
                run_id=5103,
                workflow_operation=op_obj,
                policy_root=self.tmp,
                expected_app_id=APP_ID,
            )
            ownership = SimpleNamespace(
                writer_epoch=1,
                pr_head_sha=HEAD_A,
                operation_id=op_id,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
            )
            engine = Mock()

            def post_intent(_req, _guard, _hint, record, _label):
                if include_intent_on_pr:
                    # Persist on PR, but omit id from the returned payload to force readback recovery.
                    row = pr.add_comment(format_v6_record_comment(record), is_app=True)
                    return {k: v for k, v in row.items() if k != "id"}
                # Return no id and do NOT persist on PR -> authenticated readback cannot recover it.
                return {}

            engine._post_publication_record.side_effect = post_intent
            engine._persist_completion_receipt.side_effect = lambda **kw: (
                CompletionReceiptRecord(
                    record_id=f"receipt:{kw['operation_id']}:{kw['effect_writer_epoch']}",
                    operation_id=kw["operation_id"],
                    writer_epoch=kw["effect_writer_epoch"],
                    github_effect_id=kw["github_effect_id"],
                    payload_sha256=kw["payload_sha256"],
                    completed_at="2026-11-29T00:00:00Z",
                ),
                0,
                9050,
            )
            res = V6PilotRunner(
                coordinator=Mock(),
                workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                clock=lambda: self.now,
            )._execute_maintainer_command(
                config=cfg,
                grant=SimpleNamespace(
                    generation=1,
                    lease_epoch=1,
                    to_ownership_proof=Mock(return_value=ownership),
                ),
                dual_client=DualCredentialGitHubClient(
                    workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                    broker_app_transport=_ScriptedTransport(pr.handle_app),
                ),
                engine=engine,
                request=RecoveryRequest(
                    owner=OWNER,
                    repo=REPO,
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    operation_id=op_id,
                    ownership_proof=ownership,
                    event=GitHubEventKind.ISSUE_COMMENT,
                    visibility=cfg.visibility,
                    granted_scopes=cfg.granted_scopes,
                ),
                expected_app_id=APP_ID,
                current_binding=Mock(),
                configuration=_load_trusted_configuration(self.tmp),
                owner_comment_id=99,
            )
            return pr, op_id, res

        pr_ok, op_ok, res_ok = run_case(include_intent_on_pr=True)
        self.assertEqual(res_ok[1], "completed", res_ok)
        self.assertTrue(res_ok[5])
        self.assertEqual(len(res_ok[4]), 1)
        self.assertEqual(res_ok[4][0]["resolution"], "receipt_present")
        self.assertEqual(res_ok[4][0]["operation_id"], op_ok)
        self.assertGreater(res_ok[4][0]["intent_comment_id"], 0)
        self.assertEqual(res_ok[4][0]["receipt_comment_id"], 9050)
        self.assertEqual(
            pr_ok.comments[-2]["id"],
            res_ok[4][0]["intent_comment_id"],
        )

        _pr_bad, _op_bad, res_bad = run_case(include_intent_on_pr=False)
        self.assertEqual(res_bad[1], "hold", res_bad)
        self.assertEqual(res_bad[2], "v6_ledger_write_unconfirmed")
        self.assertFalse(res_bad[5])
        self.assertEqual(res_bad[4], [])

    def test_unreadable_pause_state_holds_before_lease_or_analysis(self) -> None:
        sizes = []
        read = self.pr.handle_wf

        def oversized_comments(
            call: dict[str, Any],
        ) -> tuple[int, Mapping[str, str], Any]:
            url = urllib.parse.urlsplit(call["path"])
            if url.path == f"/repos/{self.slug}/issues/{PR_NUMBER}/comments":
                sizes.append(int(urllib.parse.parse_qs(url.query)["per_page"][0]))
                raise GitHubResponseTooLargeError()
            return read(call)

        with patch.object(self.pr, "handle_wf", side_effect=oversized_comments):
            code, outcome = self._invoke_cli("pull_request")
        self.assertEqual(code, 1, outcome)
        self.assertEqual(outcome["status"], "hold")
        self.assertEqual(outcome["diagnostic"], "v6_response_too_large")
        self.assertEqual(sizes, [100, 12, 5, 1])
        self.assertEqual(outcome["model_calls_started"], 0)
        self.assertNotIn(
            "/github/v6/lease/acquire", [route for route, _ in self.store.calls]
        )
        self.assertEqual(self.pr.reviews, [])

    def test_inline_command_holds_before_writes_if_reply_history_is_unreadable(
        self,
    ) -> None:
        self.source_comment["body"] = "@reviewsensei review pause"
        read = self.pr.handle_wf

        def unreadable_replies(
            call: dict[str, Any],
        ) -> tuple[int, Mapping[str, str], Any]:
            path = urllib.parse.urlsplit(call["path"]).path
            if path == f"/repos/{self.slug}/pulls/{PR_NUMBER}/comments":
                return 503, {}, []
            return read(call)

        with patch.object(self.pr, "handle_wf", side_effect=unreadable_replies):
            code, outcome = self._invoke_cli("pull_request_review_comment")
        self.assertEqual(code, 1, outcome)
        self.assertEqual(outcome["diagnostic"], "v6_maintainer_state_load_failed")
        self.assertFalse(load_v6_maintainer_state(self.pr.comments).paused)
        self.assertEqual(self.pr.comments, [])
        self.assertEqual(self.pr.review_comments, [])

    def test_verify_holds_when_review_pagination_fails_after_a_valid_page(self) -> None:
        self.source_comment["body"] = "@reviewsensei verify"
        self.pr.page_size = 1
        self.pr.add_review("First review", commit_id=HEAD_A)
        self.pr.add_review("Second review", commit_id=HEAD_A)
        read = self.pr.handle_wf

        def fail_second_page(
            call: dict[str, Any],
        ) -> tuple[int, Mapping[str, str], Any]:
            url = urllib.parse.urlsplit(call["path"])
            if url.path.endswith("/reviews") and urllib.parse.parse_qs(url.query).get(
                "page"
            ) == ["2"]:
                return 503, {}, []
            return read(call)

        with patch.object(self.pr, "handle_wf", side_effect=fail_second_page):
            code, outcome = self._invoke_cli("issue_comment")
        self.assertEqual(code, 1, outcome)
        self.assertEqual(outcome["status"], "hold")
        self.assertEqual(outcome["diagnostic"], "v6_maintainer_state_load_failed")
        self.assertEqual(outcome["model_calls_started"], 0)
        self.assertEqual(len(self.pr.reviews), 2)
        self.assertEqual(self.pr.comments, [])

    def _fresh_context(self) -> V6FreshAnalysisContext:
        policy, configuration = self._trusted_digests()
        batch = V6PlannedBatch(
            "batch-000",
            "@@ -1 +1 @@\n-old\n+new",
            "b" * 64,
            32,
            ("src/a.py",),
            ("h0",),
            ("h0",),
        )
        service = SimpleNamespace(
            review=Mock(
                return_value=ReviewResult(
                    summary="Clean verification review",
                    comments=(),
                    provider="fixture",
                    model="fixture",
                    review_status="complete",
                )
            )
        )
        return V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="Change",
            base_sha=self.pull["base"]["sha"],
            merge_base_sha=self.pull["base"]["sha"],
            head_sha=HEAD_A,
            inventory_sha256="c" * 64,
            inventory=(
                {
                    "path": "src/a.py",
                    "status": "modified",
                    "disposition": "text",
                    "hunk_ids": ["h0"],
                },
            ),
            non_text_changes=(),
            policy_digest=policy,
            configuration_digest=configuration,
            max_provider_calls=2,
            planned_batches=(batch,),
            all_expected_hunk_ids=("h0",),
            sub_hunks_by_parent={},
            combined_diff_sha256="f" * 64,
            provider_name="fixture",
            model_name="fixture",
            service=service,
        )

    def _run_workflow_verdict(
        self, context: V6FreshAnalysisContext
    ) -> tuple[int, dict[str, Any]]:
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=context,
        ):
            return self._invoke_cli("pull_request", require_published_verdict=True)

    def test_workspace_rebuild_reports_native_approval_and_preserves_batches(
        self,
    ) -> None:
        from review_sensei_github.v6_workspace_projection import V6LocalProjectionIndex

        root = self.tmp / "workspace"
        context = self._fresh_context()
        with patch.dict(os.environ, {"SENSEI_DIR": str(root)}):
            code, outcome = self._run_workflow_verdict(context)
        self.assertEqual(code, 0, outcome)
        self.assertTrue(outcome["approval_review_id"])
        (blob,) = root.glob("review-sensei/v1/runs/*/artifacts/sha256/*")
        payload = json.loads(blob.read_bytes())
        self.assertEqual(payload["current_head_sha"], HEAD_A)
        self.assertTrue(payload["current_approval_valid"])
        self.assertFalse(payload["local_projection_authoritative"])
        self.assertEqual(payload["github_effect_id"], outcome["github_effect_id"])
        self.assertEqual(payload["approval_review_id"], outcome["approval_review_id"])
        self.assertEqual(payload["check_run_id"], outcome["check_run_id"])
        self.assertEqual(payload["check_conclusion"], "success")
        self.assertEqual(payload["finding_instances"], [])
        self.assertEqual([b["batch_id"] for b in payload["batches"]], ["batch-000"])
        (index,) = root.rglob("projection.sqlite")
        snapshot = V6LocalProjectionIndex(index, read_only=True).snapshot()
        self.assertEqual(snapshot["meta"]["writer_authority"], "false")
        self.assertEqual(snapshot["batches"][0]["batch_id"], "batch-000")

    def test_workspace_rebuild_uses_the_two_native_instances_without_copying_prose(
        self,
    ) -> None:
        from review_sensei.human_assessment import finding_instance_fingerprint

        root = self.tmp / "workspace"
        context = self._fresh_context()
        comments = tuple(
            ReviewComment(
                path="src/a.py",
                line=1,
                side="RIGHT",
                severity="high",
                category="correctness",
                body=body,
                blocking=True,
                effective_blocking=True,
            )
            for body in ("Account for incomplete units.", "Keep the previous count.")
        )
        context.service.review.return_value = replace(
            context.service.review.return_value, comments=comments
        )
        with patch.dict(os.environ, {"SENSEI_DIR": str(root)}):
            _, outcome = self._run_workflow_verdict(context)
        self.assertEqual(outcome["check_conclusion"], "failure")
        (blob,) = root.glob("review-sensei/v1/runs/*/artifacts/sha256/*")
        raw = blob.read_text(encoding="utf-8")
        for comment in comments:
            self.assertNotIn(comment.body, raw)
        payload = json.loads(raw)
        self.assertFalse(payload["current_approval_valid"])
        self.assertEqual(payload["check_conclusion"], "failure")
        self.assertEqual(
            sorted(f["finding_instance_id"] for f in payload["finding_instances"]),
            sorted(finding_instance_fingerprint(c) for c in comments),
        )

    def test_workspace_rebuild_needs_both_native_surfaces_and_a_stable_writer(
        self,
    ) -> None:
        from review_sensei_github.v6_workspace_readback import rebuild_after_v6_review

        root = self.tmp / "workspace"
        context = self._fresh_context()
        with (
            patch.dict(os.environ, {"SENSEI_DIR": str(root)}),
            patch(
                "review_sensei_github.v6_workspace_readback.rebuild_after_v6_review",
                wraps=rebuild_after_v6_review,
            ) as reader,
        ):
            code, outcome = self._run_workflow_verdict(context)
        self.assertEqual(code, 0, outcome)
        reader.assert_called_once()
        params = reader.call_args.kwargs
        expected = self.pr.reviews[-1]
        self.assertEqual(expected["state"], "APPROVED")
        (check,) = self.pr.check_runs
        original_calls = context.service.review.call_count
        original = copy.deepcopy(vars(self.pr))
        slot = self.coordinator.status(
            pull_request=PR_NUMBER, slot_key=outcome["slot_key"]
        )
        self.assertEqual(slot.state, "IDLE")

        # The outcome and its saved IDs stay unchanged in every case.
        for label, reviews, checks, valid in (
            (
                "rest",
                [
                    {k: v for k, v in row.items() if k != "performed_via_github_app"}
                    for row in self.pr.reviews
                ],
                [check],
                True,
            ),
            ("missing-review", self.pr.reviews[:-1], [check], False),
            (
                "comment",
                [*self.pr.reviews[:-1], dict(expected, state="COMMENTED")],
                [check],
                False,
            ),
            (
                "newer-verdict",
                [
                    *self.pr.reviews,
                    dict(
                        expected,
                        id=999,
                        state="CHANGES_REQUESTED",
                        body="Later verdict",
                    ),
                ],
                [check],
                False,
            ),
            (
                "dismissed",
                [*self.pr.reviews[:-1], dict(expected, state="DISMISSED")],
                [check],
                False,
            ),
            (
                "wrong-review",
                [*self.pr.reviews[:-1], dict(expected, id=999)],
                [check],
                False,
            ),
            (
                "old-approval",
                [*self.pr.reviews[:-1], dict(expected, commit_id="d" * 40)],
                [check],
                False,
            ),
            ("missing-check", self.pr.reviews, [], False),
            ("wrong-check", self.pr.reviews, [dict(check, id=999)], False),
            ("wrong-app", self.pr.reviews, [dict(check, app={"id": 88})], False),
            ("wrong-head", self.pr.reviews, [dict(check, head_sha="d" * 40)], False),
            ("failed", self.pr.reviews, [dict(check, conclusion="failure")], False),
            ("running", self.pr.reviews, [dict(check, status="in_progress")], False),
            ("duplicates", self.pr.reviews, [check, dict(check, id=999)], False),
        ):
            with (
                self.subTest(case=label),
                patch.object(self.pr, "reviews", reviews),
                patch.object(self.pr, "check_runs", checks),
            ):
                projection = rebuild_after_v6_review(self.tmp / label, **params)[
                    "export_payload"
                ]
                self.assertEqual(projection["current_approval_valid"], valid)
                self.assertEqual(projection["effect_certainty"], "confirmed")
                if label == "missing-check":
                    self.assertFalse(projection["check_scan_inconclusive"])
                    self.assertEqual(projection["check_readback"], "absent")
                elif label == "wrong-check":
                    self.assertEqual(projection["check_readback"], "mismatched")
                    self.assertEqual(projection["next_safe_action"], "hold")
                elif valid:
                    self.assertEqual(projection["check_readback"], "matched")
        with patch(
            "review_sensei_github.v6_workspace_readback.NativeCheck.scan",
            side_effect=OSError("fixture unavailable"),
        ):
            unavailable = rebuild_after_v6_review(self.tmp / "unreadable", **params)[
                "export_payload"
            ]
            self.assertTrue(unavailable["check_scan_inconclusive"])
            self.assertEqual(unavailable["check_readback"], "inconclusive")
            self.assertEqual(unavailable["next_safe_action"], "hold")
            self.assertEqual(unavailable["effect_certainty"], "confirmed")
            self.assertFalse(unavailable["current_approval_valid"])
        for i, comment in enumerate(self.pr.comments):
            for rec in extract_v6_record_markers(comment["body"]):
                if not isinstance(rec, (WriteIntentRecord, CompletionReceiptRecord)):
                    continue
                label = f"foreign-record-id-{i}"
                other = replace(rec, record_id="unrelated-operation-record")
                comments = list(self.pr.comments)
                comments[i] = dict(comment, body=format_v6_record_marker(other))
                with (
                    self.subTest(case=label),
                    patch.object(self.pr, "comments", comments),
                ):
                    observed = rebuild_after_v6_review(self.tmp / label, **params)[
                        "export_payload"
                    ]
                    self.assertFalse(observed["current_approval_valid"])
                    if rec.operation_id.endswith(":check"):
                        self.assertEqual(observed["check_readback"], "unbound")
                if (
                    isinstance(rec, WriteIntentRecord)
                    and rec.effect_kind == "pr_review_publish"
                ):
                    # All controls retain the original receipt and the successful
                    # native surfaces. Head and path are fields of the intent.
                    for key, changed in (
                        (
                            "head",
                            dict(
                                comment,
                                body=format_v6_record_marker(
                                    replace(rec, pr_head_sha="d" * 40)
                                ),
                            ),
                        ),
                        (
                            "path",
                            dict(
                                comment,
                                body=format_v6_record_marker(
                                    replace(rec, target_location="/other/pr/reviews")
                                ),
                            ),
                        ),
                        (
                            "author",
                            dict(
                                comment,
                                user={"id": 9, "type": "User", "login": "someone"},
                            ),
                        ),
                    ):
                        comments[i] = changed
                        with (
                            self.subTest(binding=key),
                            patch.object(self.pr, "comments", comments),
                        ):
                            observed = rebuild_after_v6_review(
                                self.tmp / f"foreign-{key}", **params
                            )["export_payload"]
                            self.assertEqual(observed["check_readback"], "matched")
                            self.assertFalse(observed["current_approval_valid"])
                if isinstance(rec, WriteIntentRecord) and rec.effect_kind in {
                    "pr_review_publish",
                    "pr_approval_publish",
                }:
                    # A parsable embedded marker alone is not the exact intent
                    # comment required to identify the App's review writer.
                    comments[i] = dict(
                        comment, body="Extra prose\n\n" + format_v6_record_marker(rec)
                    )
                    with (
                        self.subTest(writer=rec.effect_kind),
                        patch.object(self.pr, "comments", comments),
                    ):
                        observed = rebuild_after_v6_review(
                            self.tmp / f"writer-{i}", **params
                        )["export_payload"]
                        self.assertFalse(observed["current_approval_valid"])
        # Keep the native verdict, check and saved outcome intact but remove
        # individual pieces of their authenticated history. No saved result
        # substitutes for the plan and its completed batch evidence.
        for record_type in (
            BatchPlanRecord,
            BatchDispatchRecord,
            BatchOutputRecord,
            UnresolvedResultRecord,
            WriteIntentRecord,
            CompletionReceiptRecord,
        ):
            for i, comment in enumerate(self.pr.comments):
                if not any(
                    isinstance(r, record_type)
                    for r in extract_v6_record_markers(comment["body"])
                ):
                    continue
                label = f"without-{record_type.__name__}-{i}"
                comments = self.pr.comments[:i] + self.pr.comments[i + 1 :]
                with (
                    self.subTest(case=label),
                    patch.object(self.pr, "comments", comments),
                ):
                    projection = rebuild_after_v6_review(self.tmp / label, **params)[
                        "export_payload"
                    ]
                    self.assertFalse(projection["current_approval_valid"])
                    if record_type is WriteIntentRecord and any(
                        isinstance(r, WriteIntentRecord)
                        and r.effect_kind == "pr_review_publish"
                        for r in extract_v6_record_markers(comment["body"])
                    ):
                        self.assertEqual(projection["check_readback"], "matched")
                    if record_type in (BatchDispatchRecord, BatchOutputRecord):
                        self.assertEqual(projection["effect_certainty"], "confirmed")
        with patch.object(
            self.coordinator,
            "status",
            side_effect=[slot, replace(slot, generation=slot.generation + 1)],
        ):
            held = rebuild_after_v6_review(self.tmp / "drift", **params)[
                "export_payload"
            ]
            self.assertFalse(held["current_approval_valid"])
            self.assertEqual(held["next_safe_action"], "hold")
        with patch.object(self.pr, "head_sha", "b" * 40):
            moved = rebuild_after_v6_review(self.tmp / "moved", **params)[
                "export_payload"
            ]
            self.assertFalse(moved["current_approval_valid"])
            self.assertEqual(moved["acknowledgment_state"], "superseded")
        self.assertEqual(context.service.review.call_count, original_calls)
        for field in ("comments", "reviews", "check_runs"):
            self.assertEqual(getattr(self.pr, field), original[field])

    def test_workflow_fails_incomplete_coverage(self) -> None:
        context = self._fresh_context()
        context.service.review.return_value = replace(
            context.service.review.return_value, review_status="partial"
        )
        rc, out = self._run_workflow_verdict(context)
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(out["check_conclusion"], "action_required")
        self.assertNotIn("published_review_verdict", out)
        self.assertEqual(self.pr.reviews, [])

    def test_workflow_cannot_treat_human_hold_with_blocker_as_verdict_one(self) -> None:
        context = self._fresh_context()
        context.service.review.return_value = replace(
            context.service.review.return_value,
            comments=(
                ReviewComment(
                    path="src/a.py",
                    line=1,
                    side="RIGHT",
                    severity="high",
                    category="correctness",
                    body="Confirm the intended return value.",
                    blocking=True,
                    effective_blocking=True,
                    needs_human=True,
                ),
            ),
        )
        rc, out = self._run_workflow_verdict(context)
        self.assertEqual(rc, 0, out)
        self.assertEqual(out["check_conclusion"], "failure")
        self.assertEqual(out["published_review_verdict"], 2)
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])

    def test_reportable_comment_outcomes_exit_zero_across_policies(self) -> None:
        blocker = (
            ReviewComment(
                path="src/a.py",
                line=1,
                side="RIGHT",
                severity="high",
                category="correctness",
                body="Fix the boundary check.",
                blocking=True,
                effective_blocking=True,
            ),
        )
        human = (
            ReviewComment(
                path="src/a.py",
                line=1,
                side="RIGHT",
                severity="medium",
                category="correctness",
                body="Confirm expected behavior.",
                blocking=False,
                effective_blocking=False,
                needs_human=True,
            ),
        )
        cases = (
            ("auto-approve", "decision_partial", human, "action_required", 2),
            ("blocking", "decision_partial", human, "action_required", 2),
            ("advisory", "decision_partial", human, "neutral", 2),
            ("blocking", "complete", blocker, "failure", 2),
            ("advisory", "complete", blocker, "neutral", 2),
            ("auto-approve", "complete", human, "action_required", 2),
            ("blocking", "complete", human, "action_required", 2),
            ("advisory", "complete", human, "neutral", 2),
        )
        for policy_mode, review_kind, comments, check, verdict in cases:
            with self.subTest(
                policy=policy_mode, kind=review_kind, comments=len(comments)
            ):
                self.tearDown()
                self.setUp()
                (self.tmp / ".reviewsensei.yml").write_text(
                    "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\n"
                    f"github:\n  writes: true\n  reviews: {policy_mode}\n",
                    encoding="utf-8",
                )
                context = self._fresh_context()
                base_result = context.service.review.return_value
                extra: dict[str, Any] = {}
                if review_kind == "decision_partial":
                    # Mirror a published primary-complete review routed to
                    # human_review by Decision triage (like PR #85).
                    extra["decision_pass"] = _sample_decision_pass(
                        comments=comments,
                        summary=base_result.summary,
                    )
                context.service.review.return_value = replace(
                    base_result,
                    review_status=(
                        "partial" if review_kind == "decision_partial" else "complete"
                    ),
                    comments=comments,
                    **extra,
                )
                rc, out = self._run_workflow_verdict(context)
                self.assertEqual(rc, 0, out)
                self.assertEqual(out["status"], "completed", out)
                self.assertEqual(out["published_review_verdict"], verdict, out)
                self.assertEqual(out["check_conclusion"], check, out)
                self.assertEqual(
                    [r["state"] for r in self.pr.reviews], ["COMMENTED"], out
                )

    def test_tampered_comment_review_state_still_fails_closed(self) -> None:
        (self.tmp / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\n"
            "github:\n  writes: true\n  reviews: blocking\n",
            encoding="utf-8",
        )
        context = self._fresh_context()
        context.service.review.return_value = replace(
            context.service.review.return_value,
            comments=(
                ReviewComment(
                    path="src/a.py",
                    line=1,
                    side="RIGHT",
                    severity="high",
                    category="correctness",
                    body="Fix the boundary check.",
                    blocking=True,
                    effective_blocking=True,
                ),
            ),
        )
        rc, out = self._run_workflow_verdict(context)
        self.assertEqual((rc, out["published_review_verdict"]), (0, 2))
        (finding_review,) = self.pr.reviews
        with patch.dict(finding_review, state="DISMISSED"):
            rc_bad, out_bad = self._run_workflow_verdict(context)
        self.assertNotEqual(rc_bad, 0, out_bad)
        self.assertEqual(out_bad["status"], "hold")
        self.assertNotIn("published_review_verdict", out_bad)
        self.assertTrue(
            {
                "approval_review_details_unverified",
                "v6_native_verdict_unconfirmed",
            }.intersection(out_bad["post_delivery_diagnostics"]),
            out_bad,
        )

    def test_mixed_coverage_approval_requires_finding_review_in_final_readback(
        self,
    ) -> None:
        from review_sensei_github import v6_post_delivery

        context = self._fresh_context()
        base_result = context.service.review.return_value
        context.service.review.return_value = replace(
            base_result,
            review_status="partial",
            comments=(),
            decision_pass=_sample_decision_pass(
                comments=(), summary=base_result.summary
            ),
        )
        # First verify the happy path: accepted coverage uncertainty approves a
        # partial review and emits verdict 2 when both APPROVED and COMMENTED
        # are present in the final readback.
        with patch.object(
            v6_post_delivery,
            "_effective_coverage_flags",
            return_value=(True, False),
        ):
            rc_ok, out_ok = self._run_workflow_verdict(context)
        self.assertEqual(rc_ok, 0, out_ok)
        self.assertEqual(out_ok["published_review_verdict"], 2, out_ok)
        self.assertEqual(out_ok["check_conclusion"], "success", out_ok)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"], out_ok
        )

        # Now hide the COMMENTED finding review ONLY on the final verdict
        # readback while leaving APPROVED visible -> must fail closed!
        real_confirm = v6_post_delivery._confirm_published_review_comment
        with (
            patch.object(
                v6_post_delivery,
                "_effective_coverage_flags",
                return_value=(True, False),
            ),
            patch.object(
                v6_post_delivery,
                "_confirm_published_review_comment",
                lambda reviews, *args, **kwargs: real_confirm(
                    [r for r in (reviews or ()) if r.get("state") != "COMMENTED"],
                    *args,
                    **kwargs,
                ),
            ),
        ):
            rc_bad, out_bad = self._run_workflow_verdict(context)
        self.assertNotEqual(rc_bad, 0, out_bad)
        self.assertEqual(out_bad["status"], "hold", out_bad)
        self.assertNotIn("published_review_verdict", out_bad)
        self.assertIn(
            "v6_native_verdict_unconfirmed",
            out_bad["post_delivery_diagnostics"],
            out_bad,
        )

    def test_inline_human_thread_open_completes_as_reportable_verdict_two(
        self,
    ) -> None:
        from review_sensei_github import v6_post_delivery

        context = self._fresh_context()
        context.service.review.return_value = replace(
            context.service.review.return_value,
            comments=(
                ReviewComment(
                    path="src/a.py",
                    line=1,
                    side="RIGHT",
                    severity="medium",
                    category="correctness",
                    body="Confirm whether this fallback is intended.",
                    blocking=False,
                    effective_blocking=False,
                    needs_human=True,
                ),
            ),
        )
        with patch.object(
            v6_post_delivery,
            "_evaluate_open_app_blocking_threads",
            return_value="approval_human_thread_open",
        ):
            rc, out = self._run_workflow_verdict(context)
        self.assertEqual(rc, 0, out)
        self.assertEqual(out["status"], "completed")
        self.assertEqual(out["published_review_verdict"], 2)
        self.assertEqual(out["check_conclusion"], "action_required")
        self.assertEqual(
            out["post_delivery_diagnostics"],
            ["human_adjudication_open", "approval_human_thread_open"],
        )
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])

    def test_open_human_thread_with_success_check_stays_fail_closed(self) -> None:
        from review_sensei_github import v6_post_delivery

        context = self._fresh_context()
        with patch.object(
            v6_post_delivery,
            "_evaluate_open_app_blocking_threads",
            return_value="approval_human_thread_open",
        ):
            rc, out = self._run_workflow_verdict(context)
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(out["status"], "hold")
        self.assertEqual(out["check_conclusion"], "success")
        self.assertNotIn("published_review_verdict", out)
        self.assertIn("approval_human_thread_open", out["post_delivery_diagnostics"])
        self.assertFalse(any(r.get("state") == "APPROVED" for r in self.pr.reviews))

    def _run_blocking_verdict(self) -> tuple[int, dict[str, Any]]:
        context = self._fresh_context()
        context.service.review.return_value = replace(
            context.service.review.return_value,
            comments=(
                ReviewComment(
                    path="src/a.py",
                    line=1,
                    side="RIGHT",
                    severity="high",
                    category="correctness",
                    body="Check the input before computing the value.",
                    blocking=True,
                    effective_blocking=True,
                ),
            ),
        )
        return self._run_workflow_verdict(context)

    def _assert_no_change_request(self) -> None:
        rc, out = self._run_blocking_verdict()
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(out["status"], "hold")
        self.assertEqual(out["check_conclusion"], "failure")
        self.assertNotIn("published_review_verdict", out)
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])

    def test_missing_pr_author_cannot_authorize_a_change_request(self) -> None:
        self.pull.pop("user")
        self._assert_no_change_request()

    def test_nonpositive_pr_author_id_cannot_authorize_a_change_request(self) -> None:
        self.pull["user"]["id"] = 0
        self._assert_no_change_request()

    def test_blank_pr_author_login_cannot_authorize_a_change_request(self) -> None:
        self.pull["user"]["login"] = " "
        self._assert_no_change_request()

    def test_valid_pr_author_allows_a_verified_change_request(self) -> None:
        rc, out = self._run_blocking_verdict()
        self.assertEqual(rc, 0, out)
        self.assertEqual(out["published_review_verdict"], 1)
        self.assertEqual(out["check_conclusion"], "failure")
        self.assertEqual([r["state"] for r in self.pr.reviews], ["CHANGES_REQUESTED"])

    def test_workflow_does_not_reuse_a_superseded_approval(self) -> None:
        context = self._fresh_context()
        rc, clean = self._run_workflow_verdict(context)
        self.assertEqual((rc, clean["published_review_verdict"]), (0, 0))
        newer = self.pr.add_review(
            "Newer changes requested", commit_id=HEAD_A, state="CHANGES_REQUESTED"
        )
        for reviewed_commit, state in (
            (HEAD_A, "CHANGES_REQUESTED"),
            (BASE_SHA, "CHANGES_REQUESTED"),
            (HEAD_A, "DISMISSED"),
        ):
            with (
                self.subTest(commit=reviewed_commit, state=state),
                patch.dict(newer, commit_id=reviewed_commit, state=state),
            ):
                rc, out = self._run_workflow_verdict(context)
                self.assertNotEqual(rc, 0, out)
                self.assertIn(
                    "v6_native_verdict_unconfirmed", out["post_delivery_diagnostics"]
                )
                self.assertNotIn("published_review_verdict", out)
        self.assertEqual(len(self.pr.reviews), 3)
        self.assertEqual(context.service.review.call_count, 1)

    def test_workflow_does_not_treat_approval_as_the_finding_receipt(self) -> None:
        context = self._fresh_context()
        rc, clean = self._run_workflow_verdict(context)
        self.assertEqual((rc, clean["published_review_verdict"]), (0, 0))
        finding_review, _ = self.pr.reviews
        self.assertEqual(finding_review["state"], "COMMENTED")
        # A matching body/id/head is not proof of the recorded finding event.
        with patch.dict(finding_review, state="APPROVED"):
            rc, out = self._run_workflow_verdict(context)
        self.assertNotEqual(rc, 0, out)
        self.assertNotIn("published_review_verdict", out)
        self.assertEqual(len(self.pr.reviews), 2)
        self.assertEqual(context.service.review.call_count, 1)

    def test_final_review_read_failure_preserves_the_verified_check(self) -> None:
        from review_sensei_github import v6_post_delivery

        scan = v6_post_delivery._scan_existing_reviews

        def unavailable_after_approval(*args, **kwargs):
            if any(r["state"] == "APPROVED" for r in self.pr.reviews):
                raise OSError("Synthetic readback failure")
            return scan(*args, **kwargs)

        with patch.object(
            v6_post_delivery, "_scan_existing_reviews", unavailable_after_approval
        ):
            rc, out = self._run_workflow_verdict(self._fresh_context())
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(out["check_run_id"], self.pr.check_runs[0]["id"])
        self.assertIn("v6_native_verdict_unconfirmed", out["post_delivery_diagnostics"])
        self.assertNotIn("published_review_verdict", out)

    def test_workflow_paused_pr_skips_cleanly_with_exit_zero(self) -> None:
        paused_rec = MaintainerStateRecord(
            record_id="maintainer-state:seed-pause",
            operation_id="op-seed-pause",
            pr_head_sha=HEAD_A,
            paused=True,
            actor="maintainer",
            updated_at="2025-11-29T00:10:00Z",
        )
        self.pr.add_comment(format_v6_record_marker(paused_rec), is_app=True)
        rc, out = self._invoke_cli("pull_request", require_published_verdict=True)
        self.assertEqual(rc, 0, out)
        self.assertEqual(out["status"], "skipped")
        self.assertEqual(out["diagnostic"], "v6_paused_by_maintainer")

    def test_verify_without_a_complete_review_runs_fresh_verification(self) -> None:
        context = self._fresh_context()
        self.source_comment.update(id=420, body="@reviewsensei verify")
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=context,
        ):
            rc, outcome = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, outcome)
        self.assertGreater(outcome["model_calls_started"], 0)
        self.assertEqual(context.service.review.call_count, 1)
        self.assertTrue(outcome["lease_released"])
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )
        self.assertIn(":command:420:verify", self.pr.reviews[0]["body"])

    def test_resume_requires_original_classification_on_assembled_review(self) -> None:
        self._check_resume_requires_classification(partial=False)

    def test_resume_requires_original_classification_on_assembled_partial(self) -> None:
        self._check_resume_requires_classification(partial=True)

    def _check_resume_requires_classification(self, *, partial: bool) -> None:
        context = replace(self._fresh_context(), has_unsupported=partial)
        comment = ReviewComment(
            path="src/a.py",
            line=2,
            body="Fixture blocker",
            severity="low",
            blocking=True,
        )
        context.service.review.return_value = replace(
            context.service.review.return_value, comments=(comment,)
        )
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=context,
        ):
            self._interrupt_after_record(UnresolvedResultRecord)
            marker, result = next(
                (c, r)
                for c in self.pr.comments
                for r in extract_v6_record_markers(c["body"])
                if isinstance(r, UnresolvedResultRecord)
            )
            envelope = dict(result.findings_payload[0])
            self.assertEqual(
                envelope["review_status"], "partial" if partial else "complete"
            )
            row = dict(envelope["findings"][0])
            for missing in (
                "finding_classification",
                "blocking",
                "effective_blocking",
                "needs_human",
                "path",
                "body",
            ):
                if missing == "finding_classification":
                    payloads = ({k: v for k, v in envelope.items() if k != missing},)
                else:
                    payloads = (
                        {
                            **envelope,
                            "findings": [
                                {k: v for k, v in row.items() if k != missing}
                            ],
                        },
                    )
                saved = replace(
                    result,
                    findings_payload=payloads,
                    payload_sha256=canonical_sha256(payloads),
                )
                # A delivery-only recovery must also hold a previously assembled batch.
                loader = (
                    patch(
                        "review_sensei_github.v6_pilot_runner._build_fresh_analysis_context_loader",
                        return_value=None,
                    )
                    if missing in {"finding_classification", "needs_human"}
                    else nullcontext()
                )
                with (
                    self.subTest(missing=missing),
                    patch.dict(marker, body=format_v6_record_marker(saved)),
                    loader,
                ):
                    rc, held = self._invoke_cli("pull_request")
                    self.assertEqual(rc, 1, held)
                    self.assertEqual(
                        held["diagnostic"], "v6_batch_findings_unverified", held
                    )
                    self.assertEqual(held["missing_evidence"], [result.record_id])
                    self.assertIn(
                        "v6_batch_findings_unverified",
                        (self.tmp / "summary").read_text(encoding="utf-8"),
                    )
                    check_summary = self.pr.check_runs[-1]["output"]["summary"]
                    self.assertIn("v6_batch_findings_unverified", check_summary)
                    self.assertIn(result.record_id, check_summary)
                    self.assertEqual(held["model_calls_started"], 0)
                    self.assertEqual(held["operation_model_calls_total"], 1)
                    self.assertNotEqual(held["check_conclusion"], "success")
                    self.assertEqual(self.pr.reviews, [])
            rc, resumed = self._invoke_cli("pull_request")
        self.assertEqual(rc, 0, resumed)
        self.assertEqual(
            (resumed["model_calls_started"], resumed["check_conclusion"]),
            (0, "action_required" if partial else "failure"),
        )
        self.assertEqual(context.service.review.call_count, 1)
        self.assertEqual([r["state"] for r in self.pr.reviews], ["COMMENTED"])
        self.assertNotIn("approval_review_id", resumed)

    def test_verify_restores_completed_sibling_blocker_before_publication(self) -> None:
        context = replace(self._fresh_context(), repository_id=REPO_ID)
        first = context.planned_batches[0]
        second_diff = "@@ -1 +1 @@\n-before\n+after"
        second = replace(
            first,
            batch_id="batch-001",
            diff_text=second_diff,
            diff_sha256=canonical_sha256(second_diff),
            prompt_bytes=len(second_diff.encode()),
            paths=("src/b.py",),
            primary_hunk_ids=("h1",),
            parent_hunk_ids=("h1",),
        )
        inventory = (
            *context.inventory,
            {**context.inventory[0], "path": "src/b.py", "hunk_ids": ["h1"]},
        )
        context = replace(
            context,
            planned_batches=(first, second),
            inventory=inventory,
            inventory_sha256=canonical_sha256(inventory),
            combined_diff_sha256=canonical_sha256((first.diff_text, second.diff_text)),
            all_expected_hunk_ids=("h0", "h1"),
        )
        clean = context.service.review.return_value
        blocker = ReviewComment(
            path="src/a.py",
            line=2,
            body="Retain the validated value.",
            severity="low",
            blocking=True,
        )
        context.service.review.side_effect = [
            replace(clean, comments=(blocker,)),
            clean,
        ]
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=context,
        ):
            self._interrupt_after_record()
            self.assertEqual(context.service.review.call_count, 1)
            self.source_comment.update(id=421, body="@reviewsensei verify")
            with patch.object(
                self.pr, "handle_app", wraps=self.pr.handle_app
            ) as writes:
                rc, out = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, out)
        self.assertEqual((out["status"], out["model_calls_started"]), ("completed", 1))
        self.assertEqual(
            [call.args[0].diff for call in context.service.review.call_args_list],
            [first.diff_text, second.diff_text],
        )
        self.assertEqual(
            (out["check_conclusion"], [r["state"] for r in self.pr.reviews]),
            ("failure", ["COMMENTED"]),
        )
        self.assertNotIn("approval_review_id", out)
        (native,) = [
            call.args[0]["body"]
            for call in writes.call_args_list
            if call.args[0]["method"] == "POST"
            and call.args[0]["path"].endswith("/reviews")
        ]
        self.assertIn(" blocking=true -->", native["comments"][0]["body"])

    def test_verify_withholds_approval_for_unclassified_completed_findings(
        self,
    ) -> None:
        context = self._fresh_context()
        result = context.service.review.return_value
        context.service.review.return_value = replace(
            result,
            comments=(
                ReviewComment(
                    path="src/a.py", line=2, body="Retain the validated value."
                ),
            ),
        )
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=context,
        ):
            self._interrupt_after_record()
            ((comment, output),) = [
                (comment, record)
                for comment in self.pr.comments
                for record in extract_v6_record_markers(comment["body"])
                if isinstance(record, BatchOutputRecord)
            ]
            current = dict(output.findings[0])
            legacy = {k: current[k] for k in ("path", "line", "body", "side")}
            cases = (
                legacy,
                {**current, "blocking": "false"},
                {k: v for k, v in current.items() if k != "effective_blocking"},
                {**current, "needs_human": 0},
                {k: v for k, v in current.items() if k != "path"},
                {k: v for k, v in current.items() if k != "body"},
                {**current, "line": "abc"},
                {**current, "unexpected_field": True},
            )
            for source_id, finding in enumerate(cases, start=630):
                record = replace(output, findings=(finding,))
                self.source_comment.update(id=source_id, body="@reviewsensei verify")
                with (
                    self.subTest(finding=finding),
                    patch.dict(comment, {"body": format_v6_record_marker(record)}),
                ):
                    rc, out = self._invoke_cli("issue_comment")
                    self.assertNotEqual(rc, 0, out)
                    self.assertEqual(
                        out["diagnostic"], "v6_batch_findings_unverified", out
                    )
                    self.assertEqual(out["missing_evidence"], [output.record_id])
                    self.assertEqual(out["model_calls_started"], 0)
                    self.assertNotEqual(out["check_conclusion"], "success")
                    self.assertNotIn("approval_review_id", out)
                    self.assertEqual(self.pr.reviews, [])
            self.assertEqual(context.service.review.call_count, 1)

            self.source_comment.update(id=429, body="@reviewsensei rescan")
            with patch.dict(
                comment,
                {"body": format_v6_record_marker(replace(output, findings=(legacy,)))},
            ):
                rc, fresh = self._invoke_cli("issue_comment")
            self.assertEqual(
                (rc, fresh["status"], fresh["model_calls_started"]), (0, "completed", 1)
            )
            self.assertEqual(context.service.review.call_count, 2)

    def _assert_full_review_rereads_completed_batch(self, kind: str) -> None:
        context = self._fresh_context()
        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=context,
        ):
            self._interrupt_after_record()
            self.assertEqual(context.service.review.call_count, 1)
            self.source_comment.update(id=425, body="@reviewsensei rescan")
            rc, out = self._invoke_cli(kind)
            self.assertEqual(rc, 0, out)
            self.assertEqual(
                (out["status"], out["model_calls_started"]), ("completed", 1)
            )
            self.assertEqual(context.service.review.call_count, 2)
            native_ids = [r["id"] for r in self.pr.reviews]
            self.assertTrue(native_ids)
            rc, replay = self._invoke_cli(kind)
            self.assertEqual(rc, 0, replay)
            self.assertEqual(replay["model_calls_started"], 0)
            self.assertEqual(context.service.review.call_count, 2)
            self.assertEqual([r["id"] for r in self.pr.reviews], native_ids)

    def test_explicit_rescan_comment_rereads_completed_batch(self) -> None:
        self._assert_full_review_rereads_completed_batch("issue_comment")

    def test_full_manual_dispatch_rereads_completed_batch(self) -> None:
        self._assert_full_review_rereads_completed_batch("workflow_dispatch")

    def test_continue_reviews_then_verify_reuses_the_same_approval_without_inference(
        self,
    ) -> None:
        context = self._fresh_context()
        service = context.service

        # Seed paused state with NO review yet on HEAD_A.
        paused_rec = MaintainerStateRecord(
            record_id="maintainer-state:seed-pause",
            operation_id="op-seed-pause",
            pr_head_sha=HEAD_A,
            paused=True,
            actor="maintainer",
            updated_at="2025-11-29T00:10:00Z",
        )
        self.pr.add_comment(format_v6_record_marker(paused_rec), is_app=True)

        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=context,
        ):
            # 1. @reviewsensei review continue unpauses and triggers initial review -> check success + APPROVE!
            self.source_comment = {
                **self.source_comment,
                "id": 301,
                "body": "@reviewsensei review continue",
            }
            rc_cont, out_cont = self._invoke_cli("issue_comment")
            self.assertEqual(rc_cont, 0, out_cont)
            self.assertEqual(out_cont["status"], "completed")
            self.assertTrue(out_cont["lease_released"])
            self.assertEqual(out_cont["check_conclusion"], "success")
            self.assertIsNotNone(out_cont["approval_review_id"])
            self.assertEqual(service.review.call_count, 1)

            # 2. Automatic pull_request event is NO LONGER skipped once unpaused.
            rc_pr, out_pr = self._invoke_cli("pull_request")
            self.assertEqual(rc_pr, 0, out_pr)
            self.assertEqual(out_pr["status"], "completed")
            self.assertEqual(out_pr["model_calls_started"], 0)
            self.assertEqual(
                out_pr.get("approval_review_id"), out_cont["approval_review_id"], out_pr
            )

            # A verification event has a new source ID but the same review evidence.
            service.review.side_effect = AssertionError("verify called the provider")
            self.source_comment = {
                **self.source_comment,
                "id": 302,
                "body": "@reviewsensei verify",
            }
            rc_verify, out_verify = self._invoke_cli("issue_comment")
            self.assertEqual(rc_verify, 0, out_verify)
            self.assertEqual(out_verify["status"], "completed")
            self.assertTrue(out_verify["lease_released"])
            self.assertEqual(out_verify["check_conclusion"], "success")
            self.assertEqual(out_verify["model_calls_started"], 0)
            self.assertEqual(
                out_verify["approval_review_id"], out_cont["approval_review_id"]
            )
            self.assertEqual(service.review.call_count, 1)
            self.assertEqual(
                [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
            )

    def test_gap3_review_remaining_routes_from_dispatch_and_comment(self) -> None:
        b1 = V6PlannedBatch(
            "batch-000",
            "@@ -1 +1 @@\n-old1\n+new1",
            "1" * 64,
            32,
            ("src/a.py",),
            ("h0",),
            ("h0",),
        )
        b2 = V6PlannedBatch(
            "batch-001",
            "@@ -1 +1 @@\n-old2\n+new2",
            "2" * 64,
            32,
            ("src/b.py",),
            ("h1",),
            ("h1",),
        )
        b3 = V6PlannedBatch(
            "batch-002",
            "@@ -1 +1 @@\n-old3\n+new3",
            "3" * 64,
            32,
            ("src/c.py",),
            ("h2",),
            ("h2",),
        )
        inv = (
            {
                "path": "src/a.py",
                "status": "modified",
                "disposition": "text",
                "hunk_ids": ["h0"],
            },
            {
                "path": "src/b.py",
                "status": "modified",
                "disposition": "text",
                "hunk_ids": ["h1"],
            },
            {
                "path": "src/c.py",
                "status": "modified",
                "disposition": "text",
                "hunk_ids": ["h2"],
            },
        )
        inv_sha = "c" * 64
        pol_sha, cfg_sha = self._trusted_digests()
        calls_seen: list[str] = []

        def _fake_review(prompt_input: Any, **_kwargs: Any) -> ReviewResult:
            calls_seen.append(str(prompt_input.diff))
            return ReviewResult(
                summary="Batch clean",
                comments=(),
                provider="fixture",
                model="fixture",
                review_status="complete",
            )

        context = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="Multi-batch PR",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=HEAD_A,
            inventory_sha256=inv_sha,
            inventory=inv,
            non_text_changes=(),
            policy_digest=pol_sha,
            configuration_digest=cfg_sha,
            max_provider_calls=1,
            planned_batches=(b1, b2, b3),
            all_expected_hunk_ids=("h0", "h1", "h2"),
            sub_hunks_by_parent={},
            combined_diff_sha256="f" * 64,
            provider_name="fixture",
            model_name="fixture",
            service=SimpleNamespace(review=_fake_review),
        )

        # Seed prior partial BatchPlanRecord + completed batch-000 on HEAD_A.
        prior_plan = BatchPlanRecord(
            record_id="plan:op-prior",
            operation_id="op-prior",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            pr_head_sha=HEAD_A,
            inventory_sha256=inv_sha,
            policy_digest=pol_sha,
            configuration_digest=cfg_sha,
            max_provider_calls=1,
            batches=tuple(b.to_plan_dict() for b in (b1, b2, b3)),
            non_text_changes=(),
        )
        prior_plan_sha = canonical_sha256(record_to_dict(prior_plan))
        out_b1 = BatchOutputRecord(
            record_id="out:op-prior:batch-000:1",
            operation_id="op-prior",
            batch_id="batch-000",
            plan_sha256=prior_plan_sha,
            attempt=1,
            hunk_ids_reviewed=("h0",),
            findings=(),
            summary="Batch 1 ok",
            provider="fixture",
            model="fixture",
            review_status="complete",
        )
        self.pr.add_comment(format_v6_record_marker(prior_plan), is_app=True)
        self.pr.add_comment(format_v6_record_marker(out_b1), is_app=True)

        with patch(
            "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
            return_value=context,
        ):
            # 1. workflow_dispatch with review_remaining="true" (budget=1): adopts batch-000, executes ONLY batch-001, pauses before batch-002.
            dispatch_payload = self._event("workflow_dispatch")
            dispatch_payload["inputs"]["review_remaining"] = "true"
            rc_disp, out_disp = self._invoke_cli("workflow_dispatch", dispatch_payload)
            self.assertEqual(rc_disp, 0, out_disp)
            self.assertTrue(self.captured_configs[-1].review_remaining)
            self.assertEqual(out_disp["status"], "paused")
            self.assertEqual(
                out_disp["diagnostic"], "review_provider_call_budget_exhausted"
            )
            self.assertNotIn("workflow_resume_attempted", out_disp)
            self.assertFalse(
                any(
                    "reviewsensei:github-throttle" in c["body"]
                    for c in self.pr.comments
                )
            )
            self.assertEqual(out_disp["model_calls_started"], 1)
            self.assertEqual(len(calls_seen), 1)
            self.assertIn("new2", calls_seen[0])

            # Simulate Coordinator slot returning to IDLE after pause (manual rerun / comment rerun).
            self.store.state = "IDLE"
            self.store.reservation_id = None

            # 2. @sensei review remaining (issue_comment): adopts batch-000 & batch-001, executes ONLY batch-002, and publishes!
            self.source_comment = {
                **self.source_comment,
                "id": 401,
                "body": "@sensei review remaining",
            }
            rc_rem, out_rem = self._invoke_cli("issue_comment")
            self.assertEqual(rc_rem, 0, out_rem)
            self.assertTrue(self.captured_configs[-1].review_remaining)
            self.assertEqual(out_rem["status"], "completed")
            self.assertTrue(out_rem["lease_released"])
            self.assertEqual(out_rem["model_calls_started"], 1)
            self.assertEqual(out_rem["check_conclusion"], "success")
            self.assertIsNotNone(out_rem["approval_review_id"])
            self.assertEqual(len(calls_seen), 2)
            self.assertIn("new3", calls_seen[1])

    def test_first_reassessment_uses_the_same_checkpoint_history_as_readback(
        self,
    ) -> None:
        self._assert_reassessment_consults_checkpoint_history(earlier_line=1)

    def test_first_reassessment_preserves_distinct_findings_on_the_same_line(
        self,
    ) -> None:
        self._assert_reassessment_consults_checkpoint_history(earlier_line=2)

    def _assert_reassessment_consults_checkpoint_history(
        self, *, earlier_line: int
    ) -> None:
        current = ReviewComment(
            "src/a.py", 2, "Confirm the input length.", needs_human=True
        )
        earlier = ReviewComment(
            "src/a.py", earlier_line, "Confirm the displayed units.", needs_human=True
        )
        instance = finding_instance_fingerprint(current)
        self.assertNotEqual(finding_instance_fingerprint(earlier), instance)
        plan = self._initial_review_plan()
        previous = replace(plan, operation_id="prior-review", record_id="prior-plan")
        batch = previous.batches[0]
        checkpoint = BatchOutputRecord(
            record_id="prior-checkpoint",
            operation_id=previous.operation_id,
            batch_id=batch["batch_id"],
            plan_sha256=canonical_sha256(record_to_dict(previous)),
            hunk_ids_reviewed=tuple(batch["primary_hunk_ids"]),
            findings=({**earlier.to_dict(), "fingerprint": instance},),
            summary="Earlier finding",
            provider="fixture",
        )
        for r in (previous, checkpoint, plan):
            self.pr.add_comment(format_v6_record_marker(r), is_app=True)
        self._seed_review_envelope_and_thread(
            comments=(current,), inventory_sha256=plan.inventory_sha256
        )
        explanation = "Added an explicit MAX_SIZE check on the input length."
        self.source_comment.update(id=727, body=f"@sensei {explanation}")
        self.provider.complete.return_value = ProviderResponse(
            text=json.dumps(
                {
                    "reply_body": "Reviewed the input length.",
                    "assessments": [
                        {
                            "fingerprint": instance,
                            "disposition": "addressed",
                            "rationale": "The added MAX_SIZE comparison checks the input length.",
                            "reply_excerpt": explanation,
                            "diff_excerpt": "+    if len(data) > MAX_SIZE: raise ValueError('too big')",
                        }
                    ],
                }
            ),
            provider="fixture",
        )
        rc, first = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, first)
        self.assertEqual(first["status"], "completed")
        state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertEqual(state.reassessed_fingerprints_for_head(HEAD_A), {instance})
        rc, readback = self._verify(728)
        self.assertEqual(rc, 0, readback)
        for outcome in (first, readback):
            self.assertEqual(outcome["check_conclusion"], "action_required")
            self.assertNotIn("approval_review_id", outcome)
            self.assertFalse(outcome.get("resolved_thread_ids"))
        self.assertFalse(self.pr.review_threads[0]["isResolved"])

    def test_gap9_reassessment_post_delivery_for_issue_and_inline_replies(self) -> None:
        # The newest verified review envelope falls beyond the old ten-page scan.
        self.pr.page_size = 1
        for i in range(10):
            self.pr.add_comment(f"Earlier discussion {i}", is_app=False)

        c1 = ReviewComment(
            path="src/a.py",
            line=2,
            body="Verify MAX_SIZE enforcement on input length.",
            blocking=False,
            effective_blocking=False,
            needs_human=True,
        )
        c2 = ReviewComment(
            path="src/b.py",
            line=2,
            body="Verify missing token check.",
            blocking=False,
            effective_blocking=False,
            needs_human=True,
        )
        fp1, fp2 = self._seed_review_envelope_and_thread(comments=(c1, c2))

        # 1. Issue comment reply clears ONLY fp1 (addressed) while fp2 stays unresolved.
        self.source_comment = {
            **self.source_comment,
            "id": 501,
            "body": "@sensei Added explicit MAX_SIZE check in src/a.py to reject oversized input.",
        }
        self.provider.complete.return_value = ProviderResponse(
            text=json.dumps(
                {
                    "reply_body": "MAX_SIZE check in src/a.py verified; src/b.py still needs verification.",
                    "assessments": [
                        {
                            "fingerprint": fp1,
                            "disposition": "addressed",
                            "rationale": "MAX_SIZE check is present in src/a.py live diff.",
                            "reply_excerpt": "Added explicit MAX_SIZE check in src/a.py to reject oversized input.",
                            "diff_excerpt": "+    if len(data) > MAX_SIZE: raise ValueError('too big')",
                        },
                        {
                            "fingerprint": fp2,
                            "disposition": "unresolved",
                            "rationale": "Human reply did not address src/b.py.",
                            "reply_excerpt": "",
                            "diff_excerpt": "",
                        },
                    ],
                }
            ),
            provider="fixture",
        )
        rc_1, out_1 = self._invoke_cli("issue_comment")
        self.assertEqual(rc_1, 0, out_1)
        self.assertEqual(out_1["status"], "completed")
        self.assertTrue(out_1["lease_released"])
        self.assertEqual(
            set(self.captured_configs[-1].capabilities),
            {"issue_reply", "review_publish", "check_publish", "thread_resolve"},
        )
        self.assertEqual(out_1["resolved_thread_ids"], ["THREAD-1"])
        self.assertTrue(self.pr.review_threads[0]["isResolved"])
        self.assertFalse(self.pr.review_threads[1]["isResolved"])
        self.assertEqual(out_1["check_conclusion"], "action_required")
        self.assertIsNone(out_1.get("approval_review_id"))
        state_1 = load_v6_maintainer_state(self.pr.comments, head_sha=HEAD_A)
        self.assertEqual(
            state_1.reassessed_fingerprints_for_head(HEAD_A), frozenset({fp1})
        )

        # 2. Inline reply clears remaining fp2 -> cumulative MaintainerStateRecord,
        # resolves THREAD-2, refreshes Check Run to success, and submits APPROVE!
        self.source_comment = {
            **self.source_comment,
            "id": 502,
            "body": "@sensei Added explicit non-empty token check in src/b.py validate.",
            "in_reply_to_id": 17,
        }
        self.provider.complete.return_value = ProviderResponse(
            text=json.dumps(
                {
                    "reply_body": "Token validation in src/b.py is now verified.",
                    "assessments": [
                        {
                            "fingerprint": fp2,
                            "disposition": "addressed",
                            "rationale": "Token check is present in src/b.py live diff.",
                            "reply_excerpt": "Added explicit non-empty token check in src/b.py validate.",
                            "diff_excerpt": "+    if not token: raise ValueError('missing token')",
                        },
                    ],
                }
            ),
            provider="fixture",
        )
        rc_2, out_2 = self._invoke_cli("pull_request_review_comment")
        self.assertEqual(rc_2, 0, out_2)
        self.assertEqual(out_2["status"], "completed")
        self.assertTrue(out_2["lease_released"])
        self.assertEqual(
            set(self.captured_configs[-1].capabilities),
            {"inline_reply", "review_publish", "check_publish", "thread_resolve"},
        )
        self.assertEqual(out_2["resolved_thread_ids"], ["THREAD-2"])
        self.assertTrue(self.pr.review_threads[1]["isResolved"])
        self.assertEqual(out_2["check_conclusion"], "success")
        self.assertIsNotNone(out_2["approval_review_id"])
        self.assertEqual(self.pr.reviews[-1]["state"], "APPROVED")
        state_2 = load_v6_maintainer_state(self.pr.comments, head_sha=HEAD_A)
        self.assertEqual(
            state_2.reassessed_fingerprints_for_head(HEAD_A), frozenset({fp1, fp2})
        )

        # 3. Idempotent replay of inline reply 502 emits zero duplicate MaintainerStateRecords and zero duplicate APPROVEs.
        ms_count_before = sum(
            1
            for c in self.pr.comments
            for r in extract_v6_record_markers(c["body"], strict=False)
            if isinstance(r, MaintainerStateRecord)
        )
        reviews_before = len(self.pr.reviews)
        rc_replay, out_replay = self._invoke_cli("pull_request_review_comment")
        self.assertEqual(rc_replay, 0, out_replay)
        self.assertEqual(out_replay["model_calls_started"], 0)
        ms_count_after = sum(
            1
            for c in self.pr.comments
            for r in extract_v6_record_markers(c["body"], strict=False)
            if isinstance(r, MaintainerStateRecord)
        )
        self.assertEqual(ms_count_before, ms_count_after)
        self.assertEqual(len(self.pr.reviews), reviews_before)


class V6MixedFragmentDiscoveryTests(_Wave2BHarness):
    def test_split_sections_and_intact_hunk_preserve_complete_batch_evidence(
        self,
    ) -> None:
        unchanged = "".join(f"keep {i}\n" for i in range(10))
        # Two long insertions split the first hunk. The unchanged lines separate
        # the short replacement into its own intact hunk.
        inserted = "".join(
            f"{i} " + ("x" * 8000 if i < 2 else "y") + "\n" for i in range(8)
        )
        self.reassessment_base = {"mixed.txt": unchanged + "old\n"}
        self.reassessment_head = {
            "mixed.txt": inserted + unchanged + "new\n",
            "other.txt": "ordinary\n",
        }
        self.files = [
            {"filename": "mixed.txt", "status": "modified"},
            {"filename": "other.txt", "status": "added"},
        ]
        (self.tmp / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: fixture\n"
            "github:\n  writes: true\n  reviews: auto-approve\n"
            "advanced:\n  review_work:\n    mode: unified\n    batch_prompt_bytes: 20000\n",
            encoding="utf-8",
        )
        git = v6_pilot_runner.UrllibGitHubTransport()
        original_read = self.pr.handle_wf

        def workflow_read(call):
            if "/compare/" in call["path"] or "/git/" in call["path"]:
                return git.request(**call)
            return original_read(call)

        self.pr.handle_wf = workflow_read
        response = ProviderResponse(
            text='{"summary":"Reviewed","comments":[]}', provider="ollama"
        )
        from tests.support.provider_common_flow_contract import recording_ollama

        send = Mock(return_value=response)
        with (
            recording_ollama(send),
            patch(
                "review_sensei_github.v6_recovery_engine.execute_v6_batch",
                wraps=execute_v6_batch,
            ) as executions,
            patch("review_sensei.discovery_work.plan_work", wraps=plan_work) as plans,
        ):
            rc, outcome = self._invoke_cli("pull_request")
            self.assertEqual((rc, outcome["status"]), (0, "completed"), outcome)
            [first, mixed] = executions.call_args_list
            context, batch = mixed.args
            self.assertEqual(context.non_text_changes, ())
            [first_id] = first.args[1].primary_hunk_ids
            parent = first_id.rsplit("#s", 1)[0]
            self.assertEqual(first_id, parent + "#s0")
            self.assertEqual(
                batch.primary_hunk_ids,
                (
                    parent + "#s1",
                    parent + "#s2",
                    parent + "#s3",
                    "mixed.txt#h2:8,4+16,4:79aca08cb4535c41",
                    "other.txt#h1:0,0+1,1:acf971f1bfc39719",
                ),
            )
            self.assertEqual(
                hashlib.sha256(batch.diff_text.encode()).hexdigest(),
                batch.diff_sha256,
            )
            sections = analyze_diff(batch.diff_text).file_records
            self.assertEqual(
                [r.canonical_path for r in sections], ["mixed.txt"] * 4 + ["other.txt"]
            )
            self.assertEqual(
                context.discovery_hunk_records[batch.diff_sha256],
                tuple(
                    hashlib.sha256(r.text.encode()).hexdigest() for r in sections[:4]
                ),
            )
            [combined] = [
                call for call in plans.call_args_list if len(call.args[1].records) == 5
            ]
            self.assertCountEqual(
                [
                    (r.diff, r.provenance, r.supplied_complete)
                    for r in combined.args[1].records
                ],
                [(r.text, "discovery-hunk", False) for r in sections[:4]]
                + [(sections[4].text, "canonical-diff", True)],
            )
            for section in sections:
                self.assertIn(section.text, send.call_args.args[0].prompt)
            terminals = [
                record
                for comment in self.pr.comments
                for record in extract_v6_record_markers(comment["body"])
                if isinstance(record, BatchOutputRecord)
            ]
            self.assertCountEqual(
                [(r.batch_id, r.hunk_ids_reviewed, r.review_status) for r in terminals],
                [
                    (b.batch_id, b.primary_hunk_ids, "complete")
                    for b in context.planned_batches
                ],
            )
            # Copying every authentic section under the old batch ID, in a
            # different order, must still reject the conflicting same-path records.
            forged = replace(
                batch, diff_text="".join(r.text for r in reversed(sections))
            )
            with self.assertRaisesRegex(
                V6FreshAnalysisError, "v6_targeted_diff_batch_mismatch"
            ):
                execute_v6_batch(context, forged, remaining_provider_calls=1)
            with self.assertRaisesRegex(
                ReviewInputError, "evidence record paths conflict"
            ):
                execute_v6_batch(
                    replace(context, targeted_diff_evidence=None),
                    forged,
                    remaining_provider_calls=1,
                )
            self.assertEqual(send.call_count, 2)

    def test_load_prior_finding_history_retains_resolved_threads_separately(
        self,
    ) -> None:
        old_head = "e" * 40
        fixed_comment = ReviewComment(
            "src/a.py", 2, "Require explicit guard check.", effective_blocking=True
        )
        open_comment = ReviewComment(
            "src/a.py", 5, "Preserve timeout bound.", effective_blocking=True
        )
        self._seed_review_envelope_and_thread(
            comments=(fixed_comment, open_comment), review_head=old_head
        )

        def read(call):
            if call["path"] == f"/repos/{self.slug}/compare/{old_head}...{HEAD_A}":
                return (
                    200,
                    {},
                    {
                        "status": "identical",
                        "merge_base_commit": {"sha": old_head},
                        "files": [],
                    },
                )
            return self.pr.handle_wf(call)

        self.pr.review_threads[0]["isResolved"] = True
        history = load_prior_finding_history(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            current_head_sha=HEAD_A,
            workflow_token_transport=_ScriptedTransport(read),
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_user_id=self.pr.reviews[-1]["user"]["id"],
        )
        self.assertEqual(history.prior_head_sha, old_head)
        self.assertEqual(
            [pf.body for pf in history.prior_findings], [open_comment.body]
        )
        self.assertEqual(
            [(pf.body, pf.thread_id) for pf in history.resolved_prior_findings],
            [(fixed_comment.body, self.pr.review_threads[0]["id"])],
        )

        # When every prior thread is resolved (1 -> 0), prior_findings is empty
        # while prior_head_sha and resolved_prior_findings are preserved.
        self.pr.review_threads[1]["isResolved"] = True
        all_resolved = load_prior_finding_history(
            owner=OWNER,
            repo=REPO,
            repository_id=REPO_ID,
            pull_request=PR_NUMBER,
            current_head_sha=HEAD_A,
            workflow_token_transport=_ScriptedTransport(read),
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_user_id=self.pr.reviews[-1]["user"]["id"],
        )
        self.assertEqual(all_resolved.prior_head_sha, old_head)
        self.assertEqual(all_resolved.prior_findings, ())
        self.assertEqual(
            [pf.thread_id for pf in all_resolved.resolved_prior_findings],
            [t["id"] for t in self.pr.review_threads],
        )


if __name__ == "__main__":
    unittest.main()
