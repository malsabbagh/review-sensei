"""End-to-end crash, concurrency, and original-run throttle qualification (#245)."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import re
import signal
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import urlsplit

from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    V6PlannedBatch,
)
from review_sensei_github.v6_maintainer_commands import load_v6_maintainer_state
from review_sensei_github.v6_pilot_runner import V6PilotRunner
from review_sensei_github.v6_recovery_engine import V6RecoveryEngine
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    CompletionReceiptRecord,
    GitHubThrottleCheckpoint,
    MaintainerStateRecord,
    ReassessmentPartRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    extract_v6_record_markers,
)
from review_sensei_github.v6_workflow_event import plan_workflow

from review_sensei.models import ProviderResponse, ReviewComment, ReviewResult
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    HEAD_A,
    HEAD_B,
    OWNER,
    PR_NUMBER,
    REPO,
    REPO_ID,
    WORKFLOW_SHA,
    _SimulatedCoordinatorStore,
    _SimulatedPRSurface,
)
from tests.github.test_v6_wave2b_integration import BASE_SHA, _Wave2BHarness
from tests.qualification.v6_one_writer_worker_qualification import (
    _generate_tls_materials,
)

ROOT = Path(__file__).resolve().parents[2]
SRC_PATH = os.pathsep.join(
    [
        str(ROOT / "src"),
        str(ROOT / "packages" / "python" / "review-sensei-github" / "src"),
    ]
)
_KILL_SIGNAL: int = getattr(signal, "SIGKILL", signal.SIGTERM)
_TERM_SIGNAL: int = getattr(signal, "SIGTERM", _KILL_SIGNAL)
WF_TOKEN = "ghp_crash_matrix_readonly_token_0001"
PROVIDER_KEY = "sk-test-crash-matrix-0001"


@dataclass
class _ProcessKillHook:
    """Send SIGKILL or SIGTERM to a running child process at an exact HTTP boundary."""

    method: str
    path_suffix: str
    process: subprocess.Popen[str]
    sig: int = _KILL_SIGNAL
    body_contains: str | None = None
    record_id_prefix: str | None = None
    record_predicate: Callable[[Any], bool] | None = None
    after_accept: bool = False
    target: str = "github"  # "github" | "provider" | "coordinator"
    hit_target: int = 1
    hits: int = 0
    triggered: bool = False

    def matches(
        self,
        *,
        target: str,
        method: str,
        path: str,
        raw_body: str,
    ) -> bool:
        if self.triggered or target != self.target:
            return False
        if method != self.method or not path.endswith(self.path_suffix):
            return False
        if self.body_contains is not None and self.body_contains not in raw_body:
            return False
        if self.record_id_prefix is not None or self.record_predicate is not None:
            try:
                decoded = json.loads(raw_body) if raw_body else {}
                text = decoded.get("body", "") if isinstance(decoded, Mapping) else ""
                recs = extract_v6_record_markers(text) if isinstance(text, str) else ()
            except Exception:
                recs = ()
            if self.record_id_prefix is not None and not any(
                getattr(r, "record_id", "").startswith(self.record_id_prefix)
                for r in recs
            ):
                return False
            if self.record_predicate is not None and not any(
                self.record_predicate(r) for r in recs
            ):
                return False
        self.hits += 1
        return self.hits >= self.hit_target

    def fire(self) -> None:
        self.triggered = True
        if os.name == "nt":
            self.process.kill()
        else:
            os.kill(self.process.pid, self.sig)


class _FakeRequest:
    """Adapter matching urllib Request interface expected by _SimulatedCoordinatorStore."""

    def __init__(self, url: str, data: bytes) -> None:
        self.full_url = url
        self.data = data


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class _LocalV6Cluster:
    """In-process HTTPS GitHub + Coordinator + HTTP OpenAI-compatible server."""

    def __init__(self, tmp_dir: Path) -> None:
        self.tmp_dir = tmp_dir
        self.lock = threading.Lock()
        self.now = 1_764_380_000.0
        self.pr = _SimulatedPRSurface(
            head_sha=HEAD_A, enable_v6_post_delivery_graphql=True
        )
        self.pr.base_sha = BASE_SHA
        self.store = _SimulatedCoordinatorStore(clock=time.time, pr=self.pr)
        self.actor_login = "maintainer"
        self.actor_id = 42
        self.actor_permission = "write"
        self.actor_association = "MEMBER"
        self.repo_info = {
            "full_name": f"{OWNER}/{REPO}",
            "id": REPO_ID,
            "fork": False,
            "default_branch": "main",
        }
        self.trees: dict[str, dict[str, str]] = {}
        self.files: list[dict[str, Any]] = []
        self.provider_calls = 0
        self.provider_script: Callable[[dict[str, Any], int], dict[str, Any]] | None = (
            None
        )
        self.kill_hook: _ProcessKillHook | None = None
        self.after_app_post: Callable[[str, str, int, dict[str, Any]], None] | None = (
            None
        )
        self.requests_log: list[tuple[str, str]] = []

        self.ca_pem, cert_pem, key_pem = _generate_tls_materials(tmp_dir)
        cluster = self

        class _GitHubCoordHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(
                self, status: int, body: Any, headers: Mapping[str, str] | None = None
            ) -> None:
                raw = (
                    b""
                    if body is None
                    else json.dumps(body).encode("utf-8")
                    if not isinstance(body, (str, bytes))
                    else (body.encode("utf-8") if isinstance(body, str) else body)
                )
                self.send_response(status)
                content_type = (
                    "application/octet-stream"
                    if isinstance(body, bytes)
                    else "text/plain; charset=utf-8"
                    if isinstance(body, str)
                    else "application/json"
                )
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (headers or {}).items():
                    raw_k = str(k)
                    raw_v = str(v)
                    if "\r" in raw_k or "\n" in raw_k or "\r" in raw_v or "\n" in raw_v:
                        raise ValueError(
                            "CRLF characters are not allowed in HTTP headers"
                        )
                    safe_k = raw_k.replace("\r", "").replace("\n", "")
                    safe_v = raw_v.replace("\r", "").replace("\n", "")
                    self.send_header(safe_k, safe_v)
                self.end_headers()
                if raw:
                    self.wfile.write(raw)

            def _handle_all(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_bytes = self.rfile.read(length) if length > 0 else b""
                raw_text = raw_bytes.decode("utf-8", errors="replace")
                parsed = urlsplit(self.path)
                path = parsed.path

                if method == "GET" and path == "/oidc/token":
                    self._send_json(200, {"value": "fixture-oidc-jwt"})
                    return

                if path.startswith("/github/v6/"):
                    with cluster.lock:
                        hook = cluster.kill_hook
                        if hook and hook.matches(
                            target="coordinator",
                            method=method,
                            path=path,
                            raw_body=raw_text,
                        ):
                            if not hook.after_accept:
                                hook.fire()
                                return
                        resp = cluster.store.opener(
                            _FakeRequest(f"https://127.0.0.1{self.path}", raw_bytes)
                        )
                        status = resp.status
                        body = json.loads(resp.read().decode("utf-8"))
                        if (
                            hook
                            and hook.triggered is False
                            and hook.hits >= hook.hit_target
                            and hook.target == "coordinator"
                            and hook.method == method
                            and path.endswith(hook.path_suffix)
                            and hook.after_accept
                        ):
                            hook.fire()
                            return
                    self._send_json(status, body)
                    return

                auth = self.headers.get("Authorization", "")
                token = (
                    auth.split(" ", 1)[1].strip()
                    if auth.lower().startswith("bearer ")
                    else ""
                )
                is_app = token.startswith("ghs_leased_")

                with cluster.lock:
                    cluster.requests_log.append((method, path))
                    if is_app and token != cluster.store.active_token:
                        self._send_json(401, {"message": "Bad credentials"})
                        return
                    target_kind = "github"
                    hook = cluster.kill_hook
                    hook_matched = bool(
                        hook
                        and hook.matches(
                            target=target_kind,
                            method=method,
                            path=path,
                            raw_body=raw_text,
                        )
                    )
                    if hook_matched and hook is not None and not hook.after_accept:
                        hook.fire()
                        return
                    payload = json.loads(raw_text) if raw_text else None
                    status, headers, body = cluster._dispatch_github(
                        method=method,
                        full_path=self.path,
                        headers=dict(self.headers),
                        body=payload,
                        is_app=is_app,
                    )
                    if (
                        method == "POST"
                        and is_app
                        and status in (200, 201)
                        and isinstance(body, Mapping)
                        and cluster.after_app_post is not None
                    ):
                        cluster.after_app_post(path, raw_text, status, dict(body))
                    if (
                        hook_matched
                        and hook is not None
                        and not hook.triggered
                        and hook.after_accept
                    ):
                        hook.fire()
                        return
                self._send_json(status, body, headers)

            def do_GET(self) -> None:
                self._handle_all("GET")

            def do_POST(self) -> None:
                self._handle_all("POST")

            def do_PATCH(self) -> None:
                self._handle_all("PATCH")

            def do_DELETE(self) -> None:
                self._handle_all("DELETE")

        class _ProviderHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_text = (
                    self.rfile.read(length).decode("utf-8", errors="replace")
                    if length > 0
                    else "{}"
                )
                req = json.loads(raw_text)
                with cluster.lock:
                    hook = cluster.kill_hook
                    if hook and hook.matches(
                        target="provider",
                        method="POST",
                        path=urlsplit(self.path).path,
                        raw_body=raw_text,
                    ):
                        if not hook.after_accept:
                            hook.fire()
                            return
                    cluster.provider_calls += 1
                    call_idx = cluster.provider_calls
                    script = cluster.provider_script
                    if script is not None:
                        content_obj = script(req, call_idx)
                    else:
                        content_obj = {
                            "summary": "Review complete.",
                            "comments": [],
                            "learning_proposals": [],
                        }
                    if (
                        hook
                        and not hook.triggered
                        and hook.target == "provider"
                        and hook.after_accept
                    ):
                        hook.fire()
                        return
                resp_payload = {
                    "id": f"chatcmpl-{call_idx}",
                    "object": "chat.completion",
                    "model": req["model"],
                    "usage": {
                        "prompt_tokens": 20,
                        "completion_tokens": 8,
                        "total_tokens": 28,
                    },
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": (
                                    content_obj
                                    if isinstance(content_obj, str)
                                    else json.dumps(content_obj)
                                ),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                }
                raw = json.dumps(resp_payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.gh_server = _ThreadedHTTPServer(("127.0.0.1", 0), _GitHubCoordHandler)
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.load_cert_chain(certfile=str(cert_pem), keyfile=str(key_pem))
        self.gh_server.socket = ssl_ctx.wrap_socket(
            self.gh_server.socket, server_side=True
        )
        self.gh_port = self.gh_server.server_address[1]
        self.gh_thread = threading.Thread(
            target=self.gh_server.serve_forever, daemon=True
        )
        self.gh_thread.start()

        self.provider_server = _ThreadedHTTPServer(("127.0.0.1", 0), _ProviderHandler)
        self.provider_server.socket = ssl_ctx.wrap_socket(
            self.provider_server.socket, server_side=True
        )
        self.provider_port = self.provider_server.server_address[1]
        self.provider_thread = threading.Thread(
            target=self.provider_server.serve_forever, daemon=True
        )
        self.provider_thread.start()

    def close(self) -> None:
        self.gh_server.shutdown()
        self.gh_server.server_close()
        self.provider_server.shutdown()
        self.provider_server.server_close()

    def set_head_files(self, ref: str, mapping: Mapping[str, str]) -> None:
        self.trees[ref] = dict(mapping)

    def _blob_sha(self, content: str) -> str:
        raw = content.encode("utf-8")
        return hashlib.sha1(
            f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False
        ).hexdigest()

    def _dispatch_github(
        self,
        *,
        method: str,
        full_path: str,
        headers: Mapping[str, str],
        body: Any,
        is_app: bool,
    ) -> tuple[int, Mapping[str, str], Any]:
        parsed = urlsplit(full_path)
        path = parsed.path
        prefix = f"/repos/{OWNER}/{REPO}"

        if method == "GET" and path == f"{prefix}/pulls/{PR_NUMBER}":
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {
                    "number": PR_NUMBER,
                    "state": self.pr.pr_state,
                    "draft": False,
                    "title": "Crash and race qualification PR",
                    "head": {
                        "sha": self.pr.head_sha,
                        "ref": "feature",
                        "repo": dict(self.repo_info),
                    },
                    "base": {
                        "sha": self.pr.base_sha,
                        "ref": "main",
                        "repo": dict(self.repo_info),
                    },
                    "user": dict(self.pr.pr_user),
                },
            )

        if (
            method == "GET"
            and path == f"{prefix}/collaborators/{self.actor_login}/permission"
        ):
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {
                    "permission": self.actor_permission,
                    "user": {
                        "id": self.actor_id,
                        "login": self.actor_login,
                        "type": "User",
                    },
                },
            )

        if method == "GET" and path.startswith(f"{prefix}/issues/comments/"):
            cid = int(path.rsplit("/", 1)[-1])
            for c in self.pr.comments:
                if c["id"] == cid:
                    return 200, {"X-RateLimit-Remaining": "999"}, dict(c)
            return 404, {}, {"message": "Not Found"}

        if method == "GET" and path.startswith(f"{prefix}/pulls/comments/"):
            cid = int(path.rsplit("/", 1)[-1])
            for rc in self.pr.review_comments:
                if rc["id"] == cid:
                    return 200, {"X-RateLimit-Remaining": "999"}, dict(rc)
            return 404, {}, {"message": "Not Found"}

        if method == "GET" and path == f"{prefix}/pulls/{PR_NUMBER}/files":
            return 200, {"X-RateLimit-Remaining": "999"}, list(self.files)

        if method == "GET" and path.startswith(f"{prefix}/compare/"):
            refs = path.split("/compare/", 1)[1]
            old_sha, _, new_sha = refs.partition("...")
            if "diff" in headers.get("Accept", ""):
                return 200, {"X-RateLimit-Remaining": "999"}, self.pr.native_review_diff
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {
                    "merge_base_commit": {"sha": old_sha},
                    "status": "identical" if old_sha == new_sha else "ahead",
                    "files": list(self.files),
                },
            )

        if method == "GET" and path.startswith(f"{prefix}/git/trees/"):
            sha = path.rsplit("/", 1)[-1]
            tree_map = self.trees.get(sha, {})
            entries = [
                {
                    "path": fpath,
                    "type": "blob",
                    "mode": "100644",
                    "sha": self._blob_sha(content),
                }
                for fpath, content in sorted(tree_map.items())
            ]
            return (
                200,
                {"X-RateLimit-Remaining": "999"},
                {"sha": sha, "truncated": False, "tree": entries},
            )

        if method == "GET" and path.startswith(f"{prefix}/git/blobs/"):
            sha = path.rsplit("/", 1)[-1]
            accept = headers.get("Accept", "") or headers.get("accept", "")
            for tree_map in self.trees.values():
                for content in tree_map.values():
                    if self._blob_sha(content) == sha:
                        raw = content.encode("utf-8")
                        if "raw" in accept:
                            return 200, {"X-RateLimit-Remaining": "999"}, raw
                        return (
                            200,
                            {"X-RateLimit-Remaining": "999"},
                            {
                                "sha": sha,
                                "size": len(raw),
                                "encoding": "base64",
                                "content": base64.b64encode(raw).decode("ascii"),
                            },
                        )
            return 404, {}, {"message": "Blob not found"}

        call = {
            "method": method,
            "path": full_path,
            "headers": dict(headers),
            "body": body,
        }
        if is_app:
            status, resp_headers, resp_body = self.pr.handle_app(call)
            if (
                method == "POST"
                and status in (200, 201)
                and path == f"{prefix}/pulls/{PR_NUMBER}/reviews"
                and isinstance(body, Mapping)
                and body.get("comments")
                and isinstance(resp_body, Mapping)
            ):
                commit_id = str(body.get("commit_id", self.pr.head_sha))
                for inline in body["comments"]:
                    cid = self.pr._next_id
                    self.pr._next_id += 1
                    thread_id = f"thread-{cid}"
                    self.pr.review_threads.append(
                        {
                            "id": thread_id,
                            "isResolved": False,
                            "path": inline["path"],
                            "diffSide": inline.get("side", "RIGHT"),
                            "originalLine": inline.get("line", 1),
                            "comments": {
                                "nodes": [
                                    {
                                        "databaseId": cid,
                                        "body": inline["body"],
                                        "author": {
                                            "login": "reviewsensei",
                                            "__typename": "Bot",
                                        },
                                        "originalCommit": {"oid": commit_id},
                                        "pullRequestReview": {
                                            "databaseId": resp_body["id"],
                                            "commit": {"oid": commit_id},
                                        },
                                    }
                                ]
                            },
                        }
                    )
                    self.pr.review_comments.append(
                        {
                            **dict(inline),
                            "id": cid,
                            "in_reply_to_id": None,
                            "pull_request_review_id": resp_body["id"],
                            "pull_request_url": (
                                f"https://127.0.0.1:{self.gh_port}/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}"
                            ),
                            "commit_id": commit_id,
                            "original_commit_id": commit_id,
                            "user": resp_body["user"],
                            "performed_via_github_app": resp_body[
                                "performed_via_github_app"
                            ],
                        }
                    )
            return status, resp_headers, resp_body
        return self.pr.handle_wf(call)


@unittest.skipUnless(
    os.name == "posix" and hasattr(signal, "SIGKILL") and hasattr(signal, "SIGTERM"),
    "requires POSIX signals",
)
class V6ChildProcessCrashRecoveryTests(unittest.TestCase):
    """Real SIGKILL/SIGTERM child-process cold recovery at remaining v6 boundaries."""

    def setUp(self) -> None:
        if (
            os.name != "posix"
            or not hasattr(signal, "SIGKILL")
            or not hasattr(signal, "SIGTERM")
        ):
            self.skipTest("requires POSIX signals")
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cluster = _LocalV6Cluster(self.tmp)
        self.addCleanup(self.cluster.close)
        self.policy_dir = self.tmp / "trusted-policy"
        self.policy_dir.mkdir()
        self._write_policy()
        self.run_id = 8000
        self.base_src = "def check(data):\n    return data\n"
        self.head_src = (
            "def check(data):\n"
            "    if len(data) > MAX_SIZE:\n"
            "        raise ValueError('too big')\n"
            "    return data\n"
        )
        self.diff_patch = (
            "@@ -1,2 +1,4 @@\n"
            " def check(data):\n"
            "+    if len(data) > MAX_SIZE:\n"
            "+        raise ValueError('too big')\n"
            "     return data\n"
        )
        self.cluster.set_head_files(BASE_SHA, {"src/a.py": self.base_src})
        self.cluster.set_head_files(HEAD_A, {"src/a.py": self.head_src})
        self.cluster.files = [
            {"filename": "src/a.py", "status": "modified", "patch": self.diff_patch}
        ]
        self.cluster.pr.native_review_diff = (
            "diff --git a/src/a.py b/src/a.py\n"
            "--- a/src/a.py\n"
            "+++ b/src/a.py\n" + self.diff_patch
        )

    def _write_policy(
        self,
        *,
        max_provider_calls: int = 8,
        review_deadline_seconds: int | None = None,
        high_signal: bool = False,
    ) -> None:
        resources = [f"    max_provider_calls: {max_provider_calls}"]
        if review_deadline_seconds is not None:
            resources.append(f"    review_deadline_seconds: {review_deadline_seconds}")
        review_block = "review:\n  quality: high-signal\n" if high_signal else ""
        (self.policy_dir / ".reviewsensei.yml").write_text(
            "schema: 1\n" + review_block + "inference:\n"
            "  backend: openai-compatible\n"
            "  model: gpt-4o-mini\n"
            "github:\n"
            "  writes: true\n"
            "  reviews: auto-approve\n"
            "  artifacts: none\n"
            "advanced:\n"
            "  endpoint:\n"
            f"    base_url: https://127.0.0.1:{self.cluster.provider_port}/v1\n"
            "    allow_custom_endpoint: true\n"
            "    credential_env: OPENAI_COMPATIBLE_API_KEY\n"
            "  resources:\n" + "\n".join(resources) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    def _records(self, kind: type[Any]) -> list[Any]:
        return [
            r
            for c in self.cluster.pr.comments
            for r in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(r, kind)
        ]

    def _make_event_and_plan(
        self,
        job_dir: Path,
        *,
        event_kind: str = "pull_request",
        comment: Mapping[str, Any] | None = None,
        head_sha: str | None = None,
    ) -> tuple[Path, str, str]:
        effective_head = head_sha or self.cluster.pr.head_sha
        event_path = job_dir / "event.json"
        if event_kind == "pull_request":
            ev = {
                "action": "synchronize",
                "repository": self.cluster.repo_info,
                "sender": {
                    "id": self.cluster.actor_id,
                    "login": self.cluster.actor_login,
                    "type": "User",
                },
                "pull_request": {
                    "number": PR_NUMBER,
                    "head": {
                        "sha": effective_head,
                        "repo": dict(self.cluster.repo_info),
                    },
                    "base": {"sha": BASE_SHA, "repo": dict(self.cluster.repo_info)},
                },
            }
            ref = f"refs/pull/{PR_NUMBER}/merge"
        elif event_kind == "issue_comment":
            assert comment is not None
            ev = {
                "action": "created",
                "repository": self.cluster.repo_info,
                "sender": {
                    "id": self.cluster.actor_id,
                    "login": self.cluster.actor_login,
                    "type": "User",
                },
                "issue": {"number": PR_NUMBER, "pull_request": {}},
                "comment": dict(comment),
            }
            ref = "refs/heads/main"
        elif event_kind == "pull_request_review_comment":
            assert comment is not None
            ev = {
                "action": "created",
                "repository": self.cluster.repo_info,
                "sender": {
                    "id": self.cluster.actor_id,
                    "login": self.cluster.actor_login,
                    "type": "User",
                },
                "pull_request": {
                    "number": PR_NUMBER,
                    "head": {
                        "sha": effective_head,
                        "repo": dict(self.cluster.repo_info),
                    },
                    "base": {"sha": BASE_SHA, "repo": dict(self.cluster.repo_info)},
                },
                "comment": dict(comment),
            }
            ref = f"refs/pull/{PR_NUMBER}/merge"
        else:
            raise ValueError(event_kind)
        event_path.write_text(json.dumps(ev), encoding="utf-8", newline="\n")

        outputs_path = job_dir / "plan.outputs"
        plan_env = {
            "PATH": os.defpath,
            "GITHUB_TOKEN": WF_TOKEN,
            "GITHUB_API_URL": f"https://127.0.0.1:{self.cluster.gh_port}",
            "SSL_CERT_FILE": str(self.cluster.ca_pem),
            "GITHUB_EVENT_NAME": event_kind,
            "GITHUB_EVENT_PATH": str(event_path),
            "GITHUB_REF": ref,
            "GITHUB_ACTOR": self.cluster.actor_login,
            "GITHUB_ACTOR_ID": str(self.cluster.actor_id),
            "GITHUB_TRIGGERING_ACTOR": self.cluster.actor_login,
            "GITHUB_REPOSITORY": f"{OWNER}/{REPO}",
            "GITHUB_REPOSITORY_ID": str(REPO_ID),
            "REPOSITORY": f"{OWNER}/{REPO}",
            "REPOSITORY_ID": str(REPO_ID),
            "PULL_REQUEST": str(PR_NUMBER),
            "HEAD_SHA": effective_head if event_kind != "issue_comment" else "",
            "POLICY_ROOT": str(self.policy_dir),
            "EVENT_KIND": event_kind,
            "GITHUB_OUTPUT": str(outputs_path),
        }
        with patch.dict(os.environ, plan_env, clear=True):
            plan_workflow()
        plan = dict(
            line.split("=", 1)
            for line in outputs_path.read_text(encoding="utf-8").splitlines()
            if "=" in line
        )
        self.assertEqual(plan["artifacts"], "none")
        self.assertEqual(plan["enabled"], "true")
        return event_path, ref, plan["plan_sha"]

    def _spawn_runner(
        self,
        *,
        event_kind: str = "pull_request",
        comment: Mapping[str, Any] | None = None,
        head_sha: str | None = None,
    ) -> tuple[subprocess.Popen[str], Path, Path]:
        self.run_id += 1
        rid = self.run_id
        job_dir = self.tmp / f"job-{rid}"
        job_dir.mkdir()
        event_path, ref, plan_sha = self._make_event_and_plan(
            job_dir, event_kind=event_kind, comment=comment, head_sha=head_sha
        )
        with self.cluster.lock:
            self.cluster.pr.run_id = rid
            self.cluster.pr.run_attempt = 1
            self.cluster.pr.run_status = "in_progress"
        outcome_path = job_dir / "v6-outcome.json"
        summary_path = job_dir / "summary.md"
        effective_head = head_sha or self.cluster.pr.head_sha
        argv = [
            sys.executable,
            "-c",
            "import sys; from review_sensei_github.cli import main; raise SystemExit(main(sys.argv[1:]))",
            "v6-run",
            "--repository",
            f"{OWNER}/{REPO}",
            "--repository-id",
            str(REPO_ID),
            "--pull-request",
            str(PR_NUMBER),
            "--head-sha",
            effective_head if event_kind != "issue_comment" else "",
            "--event",
            event_kind,
            "--coordinator-url",
            f"https://127.0.0.1:{self.cluster.gh_port}",
            "--github-api-url",
            f"https://127.0.0.1:{self.cluster.gh_port}",
            "--run-id",
            str(rid),
            "--run-attempt",
            "1",
            "--workflow-sha",
            WORKFLOW_SHA,
            "--analyze-fresh-pr",
            "--workflow-event-path",
            str(event_path),
            "--policy-root",
            str(self.policy_dir),
            "--expected-app-id",
            str(APP_ID),
            "--expected-bot-login",
            BOT_LOGIN,
            "--outcome",
            str(outcome_path),
            "--step-summary-path",
            str(summary_path),
        ]
        env = {
            "PATH": os.defpath,
            "PYTHONPATH": SRC_PATH,
            "HOME": str(job_dir),
            "RUNNER_TEMP": str(job_dir),
            "GITHUB_WORKSPACE": str(job_dir),
            "SSL_CERT_FILE": str(self.cluster.ca_pem),
            "GITHUB_TOKEN": WF_TOKEN,
            "GITHUB_API_URL": f"https://127.0.0.1:{self.cluster.gh_port}",
            "GITHUB_EVENT_NAME": event_kind,
            "GITHUB_EVENT_PATH": str(event_path),
            "GITHUB_REF": ref,
            "GITHUB_ACTOR": self.cluster.actor_login,
            "GITHUB_ACTOR_ID": str(self.cluster.actor_id),
            "GITHUB_TRIGGERING_ACTOR": self.cluster.actor_login,
            "GITHUB_REPOSITORY": f"{OWNER}/{REPO}",
            "GITHUB_REPOSITORY_ID": str(REPO_ID),
            "GITHUB_RUN_ID": str(rid),
            "GITHUB_RUN_ATTEMPT": "1",
            "ACTIONS_ID_TOKEN_REQUEST_URL": f"https://127.0.0.1:{self.cluster.gh_port}/oidc/token",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-req-secret",
            "V6_EXPECTED_PLAN_SHA": plan_sha,
            "OPENAI_COMPATIBLE_API_KEY": PROVIDER_KEY,
        }
        proc = subprocess.Popen(
            argv,
            cwd=str(job_dir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return proc, outcome_path, job_dir

    def _run_until_killed(
        self,
        hook_factory: Callable[[subprocess.Popen[str]], _ProcessKillHook],
        *,
        event_kind: str = "pull_request",
        comment: Mapping[str, Any] | None = None,
    ) -> tuple[Path, Path]:
        proc, outcome_path, job_dir = self._spawn_runner(
            event_kind=event_kind, comment=comment
        )
        hook = hook_factory(proc)
        with self.cluster.lock:
            self.cluster.kill_hook = hook
        try:
            stdout, stderr = proc.communicate(timeout=45)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
            self.fail(f"child process timed out before {hook.sig}:\n{stderr}")
        self.assertTrue(hook.triggered, f"kill hook did not fire:\n{stdout}\n{stderr}")
        if hook.sig == _TERM_SIGNAL:
            self.assertIn(proc.returncode, (-_TERM_SIGNAL, 130, 1), stderr)
            self.assertIn(self.cluster.store.state, {"ACTIVE", "RECONCILING"})
        else:
            self.assertEqual(proc.returncode, -hook.sig, stderr)
            self.assertEqual(self.cluster.store.state, "ACTIVE")
        self.assertFalse(outcome_path.exists())
        with self.cluster.lock:
            self.cluster.kill_hook = None
            self.cluster.pr.run_status = "completed"
        return outcome_path, job_dir

    def _run_to_completion(
        self,
        *,
        event_kind: str = "pull_request",
        comment: Mapping[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any], Path]:
        proc, outcome_path, job_dir = self._spawn_runner(
            event_kind=event_kind, comment=comment
        )
        stdout, stderr = proc.communicate(timeout=45)
        self.assertTrue(outcome_path.is_file(), f"missing outcome:\n{stdout}\n{stderr}")
        self.assertFalse(
            (job_dir / ".reviewsensei").exists(),
            "github.artifacts: none must not create private artifact dir",
        )
        return (
            proc.returncode,
            json.loads(outcome_path.read_text(encoding="utf-8")),
            job_dir,
        )

    def test_sigkill_after_batch_dispatch_before_attempt_holds_with_zero_re_inference(
        self,
    ) -> None:
        self.cluster.provider_script = lambda _req, _idx: {
            "summary": "Clean.",
            "comments": [],
        }
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="POST",
                path_suffix=f"/issues/{PR_NUMBER}/comments",
                process=proc,
                sig=_KILL_SIGNAL,
                body_contains="reviewsensei:v6:batch-dispatch:v1",
                after_accept=True,
            )
        )
        self.assertEqual(len(self._records(BatchDispatchRecord)), 1)
        self.assertEqual(self._records(BatchAttemptRecord), [])
        self.assertEqual(self._records(BatchOutputRecord), [])
        calls_after_kill = self.cluster.provider_calls

        rc, held, _ = self._run_to_completion()
        self.assertEqual(rc, 1, held)
        self.assertEqual(held["status"], "hold", held)
        self.assertEqual(held["diagnostic"], "ambiguous_batch_inference_outcome")
        self.assertEqual(held["model_calls_started"], 0)
        self.assertEqual(self.cluster.provider_calls, calls_after_kill)
        self.assertEqual(self.cluster.pr.reviews, [])
        self.assertEqual(self.cluster.pr.check_runs, [])

    def test_sigterm_at_batch_checkpoint_parts_and_activation_boundaries(self) -> None:
        # Sub-case A: >64 KiB batch output emits batch-part:* ResultPartRecord(s) before
        # BatchOutputRecord activation. SIGTERM right after batch-part: lands must leave
        # the batch unconfirmed and refuse re-inference on cold successor.
        big_comments = [
            {
                "path": "src/a.py",
                "line": 2,
                "body": f"Batch part {i:03d}: " + ("verify bound " * 32),
                "blocking": False,
                "severity": "low",
                "category": "maintainability",
            }
            for i in range(130)
        ]
        self.cluster.provider_script = lambda _req, _idx: {
            "summary": "Large batch output.",
            "comments": big_comments,
        }
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="POST",
                path_suffix=f"/issues/{PR_NUMBER}/comments",
                process=proc,
                sig=_TERM_SIGNAL,
                body_contains="batch-part:",
                after_accept=True,
            )
        )
        self.assertTrue(
            any(
                r.record_id.startswith("batch-part:")
                for r in self._records(ResultPartRecord)
            )
        )
        self.assertEqual(self._records(BatchOutputRecord), [])
        calls_a = self.cluster.provider_calls

        rc_a, held_a, _ = self._run_to_completion()
        self.assertEqual(rc_a, 1, held_a)
        self.assertEqual(held_a["diagnostic"], "ambiguous_batch_inference_outcome")
        self.assertEqual(held_a["model_calls_started"], 0)
        self.assertEqual(self.cluster.provider_calls, calls_a)
        self.assertEqual(self.cluster.pr.reviews, [])

        # Sub-case B: Fresh PR where batch inference returns malformed output and persists
        # BatchAttemptRecord, then SIGTERM hits right after BatchAttemptRecord activation
        # (after_accept=True) before lease release. Cold successor observes the durable
        # BatchAttemptRecord and finishes/holds with 0 duplicate calls.
        self.tearDown()
        self.setUp()
        self.cluster.provider_script = lambda _req, _idx: "NOT_JSON_BATCH_OUTPUT"
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="POST",
                path_suffix=f"/issues/{PR_NUMBER}/comments",
                process=proc,
                sig=_TERM_SIGNAL,
                body_contains="reviewsensei:v6:batch-attempt:v1",
                after_accept=True,
            )
        )
        self.assertEqual(len(self._records(BatchAttemptRecord)), 1)
        calls_b = self.cluster.provider_calls

        rc_b, held_b, _ = self._run_to_completion()
        self.assertEqual(rc_b, 1, held_b)
        self.assertEqual(held_b["model_calls_started"], 0)
        self.assertEqual(self.cluster.provider_calls, calls_b)
        self.assertEqual(self.cluster.pr.reviews, [])

    def test_sigkill_after_result_part_before_manifest_and_after_manifest_before_intent(
        self,
    ) -> None:
        # Create >64 KiB compressed findings payload so _persist_initial_result
        # partitions into result-part:v1 + result-manifest:v1.
        big_comments = [
            {
                "path": "src/a.py",
                "line": 2,
                "body": f"Finding {i:03d}: "
                + "".join(
                    base64.b64encode(
                        hashlib.sha256(f"{i}-{j}".encode()).digest()
                    ).decode("ascii")
                    for j in range(90)
                ),
                "blocking": False,
                "severity": "low",
                "category": "maintainability",
            }
            for i in range(25)
        ]
        self.cluster.provider_script = lambda _req, _idx: {
            "summary": "Large clean-ish review.",
            "comments": big_comments,
        }

        # Sub-case A: SIGKILL after result-part:v1 lands, BEFORE result-manifest:v1.
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="POST",
                path_suffix=f"/issues/{PR_NUMBER}/comments",
                process=proc,
                sig=_KILL_SIGNAL,
                record_id_prefix="result-part:",
                after_accept=True,
            )
        )
        self.assertEqual(len(self._records(ResultManifestRecord)), 0)
        self.assertTrue(
            any(
                r.record_id.startswith("result-part:")
                for r in self._records(ResultPartRecord)
            )
        )
        calls_a = self.cluster.provider_calls
        rc_a, held_a, _ = self._run_to_completion()
        self.assertEqual(rc_a, 1, held_a)
        self.assertEqual(
            held_a["diagnostic"], "incomplete_partitioned_result_missing_manifest"
        )
        self.assertEqual(held_a["model_calls_started"], 0)
        self.assertEqual(self.cluster.provider_calls, calls_a)

        # Sub-case B: Fresh PR where SIGKILL lands after result-manifest:v1, BEFORE write_intent.
        self.tearDown()
        self.setUp()
        self.cluster.provider_script = lambda _req, _idx: {
            "summary": "Large clean-ish review.",
            "comments": big_comments,
        }
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="POST",
                path_suffix=f"/issues/{PR_NUMBER}/comments",
                process=proc,
                sig=_KILL_SIGNAL,
                body_contains="reviewsensei:v6:result-manifest:v1",
                after_accept=True,
            )
        )
        self.assertEqual(len(self._records(ResultManifestRecord)), 1)
        self.assertEqual(self._records(WriteIntentRecord), [])
        calls_b = self.cluster.provider_calls

        rc_b, done_b, _ = self._run_to_completion()
        self.assertEqual(rc_b, 0, done_b)
        self.assertEqual(done_b["status"], "completed")
        self.assertEqual(done_b["model_calls_started"], 0)
        self.assertEqual(self.cluster.provider_calls, calls_b)
        self.assertTrue(done_b["lease_released"])
        self.assertEqual(self.cluster.store.state, "IDLE")
        self.assertEqual(
            [r["state"] for r in self.cluster.pr.reviews], ["COMMENTED", "APPROVED"]
        )
        self.assertEqual(len(self.cluster.pr.check_runs), 1)

    def test_sigkill_after_validated_receipts_and_before_lease_release(self) -> None:
        self.cluster.provider_script = lambda _req, _idx: {
            "summary": "Clean.",
            "comments": [],
        }

        # Kill right after the COMMENT receipt lands (before check intent).
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="POST",
                path_suffix=f"/issues/{PR_NUMBER}/comments",
                process=proc,
                sig=_KILL_SIGNAL,
                body_contains="reviewsensei:v6:receipt:v1",
                hit_target=1,
                after_accept=True,
            )
        )
        self.assertEqual(len(self._records(CompletionReceiptRecord)), 1)
        self.assertEqual([r["state"] for r in self.cluster.pr.reviews], ["COMMENTED"])
        self.assertEqual(self.cluster.pr.check_runs, [])
        comment_id = self.cluster.pr.reviews[0]["id"]
        calls = self.cluster.provider_calls

        # Next child runs until AFTER check receipt lands (before APPROVE intent).
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="POST",
                path_suffix=f"/issues/{PR_NUMBER}/comments",
                process=proc,
                sig=_KILL_SIGNAL,
                body_contains="reviewsensei:v6:receipt:v1",
                hit_target=1,
                after_accept=True,
            )
        )
        self.assertEqual(len(self._records(CompletionReceiptRecord)), 2)
        self.assertEqual(len(self.cluster.pr.check_runs), 1)
        check_id = self.cluster.pr.check_runs[0]["id"]
        self.assertEqual([r["state"] for r in self.cluster.pr.reviews], ["COMMENTED"])
        self.assertEqual(self.cluster.provider_calls, calls)

        # Next child runs until AFTER APPROVE receipt lands (before lease/release).
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="POST",
                path_suffix="/github/v6/lease/release",
                target="coordinator",
                process=proc,
                sig=_KILL_SIGNAL,
                after_accept=False,
            )
        )
        self.assertEqual(len(self._records(CompletionReceiptRecord)), 3)
        self.assertEqual(
            [r["state"] for r in self.cluster.pr.reviews], ["COMMENTED", "APPROVED"]
        )
        approve_id = self.cluster.pr.reviews[1]["id"]
        self.assertEqual(self.cluster.provider_calls, calls)

        # Cold successor drains and reconciles clean receipts to IDLE without duplicates.
        rc, done, _ = self._run_to_completion()
        self.assertEqual(
            (rc, done["status"], done["lease_released"]), (0, "completed", True)
        )
        self.assertEqual(self.cluster.store.state, "IDLE")
        self.assertEqual(done["model_calls_started"], 0)
        self.assertEqual(self.cluster.provider_calls, calls)
        self.assertEqual(
            [r["id"] for r in self.cluster.pr.reviews], [comment_id, approve_id]
        )
        self.assertEqual([c["id"] for c in self.cluster.pr.check_runs], [check_id])

    def test_sigkill_at_reassessment_part_journal_and_evidence_activation(self) -> None:
        # Step 1: Publish a single review with two needs_human findings across two files
        # under high-signal review quality so targeted reassessment exercises
        # ReassessmentPartRecord, reply receipt, and MaintainerStateRecord activation.
        self._write_policy(high_signal=True)
        self.cluster.set_head_files(
            BASE_SHA,
            {
                "src/a.py": self.base_src,
                "src/b.py": "def validate(token):\n    return token\n",
            },
        )
        self.cluster.set_head_files(
            HEAD_A,
            {
                "src/a.py": self.head_src,
                "src/b.py": "def validate(token):\n    if not token:\n        raise ValueError('missing')\n    return token\n",
            },
        )
        b_patch = (
            "@@ -1,2 +1,4 @@\n"
            " def validate(token):\n"
            "+    if not token:\n"
            "+        raise ValueError('missing')\n"
            "     return token\n"
        )
        self.cluster.files = [
            {"filename": "src/a.py", "status": "modified", "patch": self.diff_patch},
            {"filename": "src/b.py", "status": "modified", "patch": b_patch},
        ]
        self.cluster.pr.native_review_diff = (
            self.cluster.pr.native_review_diff
            + "diff --git a/src/b.py b/src/b.py\n"
            + "--- a/src/b.py\n"
            + "+++ b/src/b.py\n"
            + b_patch
        )

        def initial_provider(req: dict[str, Any], _idx: int) -> Any:
            prompt = req["messages"][-1]["content"]
            comments = []
            if "src/a.py" in prompt:
                comments.append(
                    {
                        "path": "src/a.py",
                        "line": 2,
                        "body": "Confirm the MAX_SIZE limit in check.",
                        "blocking": True,
                        "severity": "high",
                        "category": "correctness",
                    }
                )
            if "src/b.py" in prompt:
                comments.append(
                    {
                        "path": "src/b.py",
                        "line": 2,
                        "body": "Confirm the missing token guard in validate.",
                        "blocking": True,
                        "severity": "high",
                        "category": "correctness",
                    }
                )
            return {"summary": "Check A and B.", "comments": comments}

        self.cluster.provider_script = initial_provider
        rc, initial, _ = self._run_to_completion()
        self.assertEqual((rc, initial["status"]), (0, "completed"), initial)
        self.assertEqual(initial["check_conclusion"], "action_required")
        (saved_review,) = self._records(UnresolvedResultRecord)
        review_comments = saved_review.findings_payload[0]["comments"]
        self.assertEqual(len(review_comments), 2)
        instances = [
            re.search(r"instance=([0-9a-f]{64})", c["body"]).group(1)  # type: ignore[union-attr]
            for c in review_comments
        ]
        target_fp = instances[0]
        self.assertEqual(len(self.cluster.pr.review_threads), 2)

        explanation = "Added explicit MAX_SIZE comparison to reject oversized inputs."
        human_comment = {
            "id": 9101,
            "body": f"@reviewsensei reassess finding {target_fp} commit {HEAD_A}\n{explanation}",
            "user": {
                "id": self.cluster.actor_id,
                "login": self.cluster.actor_login,
                "type": "User",
            },
            "author_association": "MEMBER",
            "created_at": "2026-11-29T02:00:00Z",
            "updated_at": "2026-11-29T02:00:00Z",
            "issue_url": f"https://127.0.0.1:{self.cluster.gh_port}/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}",
        }
        self.cluster.pr.comments.append(human_comment)

        self.cluster.provider_script = lambda _req, _idx: {
            "reply_body": "Verified MAX_SIZE guard.",
            "assessments": [
                {
                    "fingerprint": target_fp,
                    "disposition": "addressed",
                    "rationale": "MAX_SIZE comparison rejects oversized input.",
                    "reply_excerpt": explanation,
                    "diff_excerpt": "+    if len(data) > MAX_SIZE:",
                }
            ],
        }

        # Sub-case A: SIGKILL after reply CompletionReceiptRecord BEFORE MaintainerStateRecord.
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="POST",
                path_suffix=f"/issues/{PR_NUMBER}/comments",
                process=proc,
                sig=_KILL_SIGNAL,
                body_contains="reviewsensei:v6:maintainer-state:v1",
                after_accept=False,
            ),
            event_kind="issue_comment",
            comment=human_comment,
        )
        self.assertEqual(self._records(MaintainerStateRecord), [])
        self.assertFalse(any(t["isResolved"] for t in self.cluster.pr.review_threads))
        calls_after_reply = self.cluster.provider_calls

        # Cold successor recovers the reply receipt with 0 model calls, activates
        # MaintainerStateRecord once, resolves thread 0, and leaves thread 1 open.
        rc_r, recovered, _ = self._run_to_completion(
            event_kind="issue_comment", comment=human_comment
        )
        self.assertEqual((rc_r, recovered["status"]), (0, "completed"), recovered)
        self.assertEqual(recovered["model_calls_started"], 0)
        self.assertEqual(self.cluster.provider_calls, calls_after_reply)
        self.assertEqual(len(self._records(MaintainerStateRecord)), 1)
        self.assertEqual(
            [t["isResolved"] for t in self.cluster.pr.review_threads], [True, False]
        )
        self.assertEqual(recovered["check_conclusion"], "action_required")
        self.assertIsNone(recovered.get("approval_review_id"))

        # Sub-case B: Inline maintainer command SIGKILL after MaintainerStateRecord
        # and inline_reply acceptance (before CompletionReceiptRecord) -> cold replay
        # must reconcile the existing reply and NOT duplicate MaintainerStateRecord or the reply.
        second_fp = instances[1]
        inline_cmd = {
            "id": 9102,
            "in_reply_to_id": self.cluster.pr.review_comments[1]["id"],
            "body": f"@reviewsensei dismiss {second_fp} --reason validated_manually",
            "user": {
                "id": self.cluster.actor_id,
                "login": self.cluster.actor_login,
                "type": "User",
            },
            "author_association": "MEMBER",
            "created_at": "2026-11-29T03:00:00Z",
            "updated_at": "2026-11-29T03:00:00Z",
            "pull_request_url": f"https://127.0.0.1:{self.cluster.gh_port}/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}",
        }
        self.cluster.pr.review_comments.append(inline_cmd)
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="POST",
                path_suffix="/replies",
                process=proc,
                sig=_KILL_SIGNAL,
                after_accept=True,
            ),
            event_kind="pull_request_review_comment",
            comment=inline_cmd,
        )
        self.assertEqual(len(self._records(MaintainerStateRecord)), 2)

        rc_cmd, done_cmd, _ = self._run_to_completion(
            event_kind="pull_request_review_comment", comment=inline_cmd
        )
        self.assertEqual((rc_cmd, done_cmd["status"]), (0, "completed"), done_cmd)
        self.assertEqual(len(self._records(MaintainerStateRecord)), 2)
        cmd_op = f"v6:{REPO_ID}:{PR_NUMBER}:command:{inline_cmd['id']}"
        self.assertEqual(
            len(
                [
                    r
                    for r in self._records(MaintainerStateRecord)
                    if r.operation_id == cmd_op
                ]
            ),
            1,
        )
        cmd_replies = [
            rc
            for rc in self.cluster.pr.review_comments
            if f"<!-- reviewsensei:command-reply op={cmd_op} -->"
            in str(rc.get("body", ""))
        ]
        self.assertEqual(len(cmd_replies), 1)
        cmd_receipts = [
            r
            for r in self._records(CompletionReceiptRecord)
            if r.operation_id == cmd_op
        ]
        self.assertEqual(len(cmd_receipts), 1)
        self.assertEqual(cmd_receipts[0].github_effect_id, cmd_replies[0]["id"])
        self.assertEqual(done_cmd["check_conclusion"], "success")
        self.assertIsNotNone(done_cmd.get("approval_review_id"))
        self.assertEqual(
            len([r for r in self.cluster.pr.reviews if r["state"] == "APPROVED"]), 1
        )

        # Sub-case C: SIGKILL after WriteIntentRecord is durable, BEFORE GitHub accepts
        # POST .../replies (after_accept=False) -> cold takeover must hold fail-closed
        # with unproved_non_submission_after_intent (never blindly double-posting) and
        # leave exactly 1 MaintainerStateRecord, 0 replies, and 0 CompletionReceiptRecords.
        self.tearDown()
        self.setUp()
        self._write_policy(high_signal=True)
        self.cluster.set_head_files(
            BASE_SHA,
            {
                "src/a.py": self.base_src,
                "src/b.py": "def validate(token):\n    return token\n",
            },
        )
        self.cluster.set_head_files(
            HEAD_A,
            {
                "src/a.py": self.head_src,
                "src/b.py": "def validate(token):\n    if not token:\n        raise ValueError('missing')\n    return token\n",
            },
        )
        self.cluster.files = [
            {"filename": "src/a.py", "status": "modified", "patch": self.diff_patch},
            {"filename": "src/b.py", "status": "modified", "patch": b_patch},
        ]
        self.cluster.pr.native_review_diff = (
            self.cluster.pr.native_review_diff
            + "diff --git a/src/b.py b/src/b.py\n"
            + "--- a/src/b.py\n"
            + "+++ b/src/b.py\n"
            + b_patch
        )
        self.cluster.provider_script = initial_provider
        rc_pre, done_pre, _ = self._run_to_completion(event_kind="pull_request")
        self.assertEqual((rc_pre, done_pre["status"]), (0, "completed"), done_pre)
        (pre_saved_review,) = self._records(UnresolvedResultRecord)
        pre_cmd_instances = [
            re.search(r"instance=([0-9a-f]{64})", c["body"]).group(1)  # type: ignore[union-attr]
            for c in pre_saved_review.findings_payload[0]["comments"]
        ]
        pre_inline_cmd = {
            "id": 9103,
            "in_reply_to_id": self.cluster.pr.review_comments[1]["id"],
            "body": f"@reviewsensei dismiss {pre_cmd_instances[1]} --reason validated_manually",
            "user": {
                "id": self.cluster.actor_id,
                "login": self.cluster.actor_login,
                "type": "User",
            },
            "author_association": "MEMBER",
            "created_at": "2026-11-29T03:05:00Z",
            "updated_at": "2026-11-29T03:05:00Z",
            "pull_request_url": f"https://127.0.0.1:{self.cluster.gh_port}/repos/{OWNER}/{REPO}/pulls/{PR_NUMBER}",
        }
        self.cluster.pr.review_comments.append(pre_inline_cmd)
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="POST",
                path_suffix="/replies",
                process=proc,
                sig=_KILL_SIGNAL,
                after_accept=False,
            ),
            event_kind="pull_request_review_comment",
            comment=pre_inline_cmd,
        )
        pre_cmd_op = f"v6:{REPO_ID}:{PR_NUMBER}:command:{pre_inline_cmd['id']}"
        self.assertEqual(
            len(
                [
                    r
                    for r in self._records(MaintainerStateRecord)
                    if r.operation_id == pre_cmd_op
                ]
            ),
            1,
        )
        self.assertEqual(
            len(
                [
                    r
                    for r in self._records(WriteIntentRecord)
                    if r.operation_id == pre_cmd_op
                ]
            ),
            1,
        )
        rc_hold, held_cmd, _ = self._run_to_completion(
            event_kind="pull_request_review_comment", comment=pre_inline_cmd
        )
        self.assertNotEqual(rc_hold, 0, held_cmd)
        self.assertEqual(held_cmd["status"], "hold", held_cmd)
        self.assertEqual(
            held_cmd["diagnostic"], "unproved_non_submission_after_intent", held_cmd
        )
        self.assertEqual(
            len(
                [
                    r
                    for r in self._records(MaintainerStateRecord)
                    if r.operation_id == pre_cmd_op
                ]
            ),
            1,
        )
        self.assertEqual(
            len(
                [
                    rc
                    for rc in self.cluster.pr.review_comments
                    if f"<!-- reviewsensei:command-reply op={pre_cmd_op} -->"
                    in str(rc.get("body", ""))
                ]
            ),
            0,
        )
        self.assertEqual(
            len(
                [
                    r
                    for r in self._records(CompletionReceiptRecord)
                    if r.operation_id == pre_cmd_op
                ]
            ),
            0,
        )

    def test_sigkill_at_reassessment_part_journal_pending_cursor_and_confirmed_part(
        self,
    ) -> None:
        # Exercise ReassessmentPartRecord cursor claim & confirmation boundaries
        # using a pending needs_human finding and an oversized dictionary-compressible
        # diff (>256 KiB) so PartJournal partitions and commits parts incrementally.
        b_lines = ["    x = check(x)\n" for _ in range(17000)]
        b_head = "def helper(x):\n" + "".join(b_lines) + "    return x\n"
        b_patch = (
            f"@@ -1,2 +1,{len(b_lines) + 2} @@\n"
            " def helper(x):\n"
            + "".join(f"+{line}" for line in b_lines)
            + "     return x\n"
        )

        def setup_part_pr() -> tuple[str, dict[str, Any]]:
            self._write_policy(max_provider_calls=12, high_signal=True)
            self.cluster.set_head_files(
                BASE_SHA,
                {
                    "src/a.py": self.base_src,
                    "src/b.py": "def helper(x):\n    return x\n",
                },
            )
            self.cluster.set_head_files(
                HEAD_A,
                {
                    "src/a.py": self.head_src,
                    "src/b.py": b_head,
                },
            )
            self.cluster.files = [
                {
                    "filename": "src/a.py",
                    "status": "modified",
                    "patch": self.diff_patch,
                },
                {"filename": "src/b.py", "status": "modified", "patch": b_patch},
            ]
            self.cluster.pr.native_review_diff = (
                "diff --git a/src/a.py b/src/a.py\n"
                "--- a/src/a.py\n"
                "+++ b/src/a.py\n"
                + self.diff_patch
                + "diff --git a/src/b.py b/src/b.py\n"
                + "--- a/src/b.py\n"
                + "+++ b/src/b.py\n"
                + b_patch
            )
            self.cluster.provider_script = lambda _req, _idx: {
                "summary": "Single pending finding.",
                "comments": [
                    {
                        "path": "src/a.py",
                        "line": 2,
                        "body": "Confirm helper and check size validation.",
                        "blocking": True,
                        "severity": "high",
                        "category": "correctness",
                    }
                ],
            }
            rc, init, _ = self._run_to_completion()
            self.assertEqual((rc, init["status"]), (0, "completed"), init)
            self.assertEqual(init["check_conclusion"], "action_required")
            (saved_review,) = self._records(UnresolvedResultRecord)
            fp = re.search(  # type: ignore[union-attr]
                r"instance=([0-9a-f]{64})",
                saved_review.findings_payload[0]["comments"][0]["body"],
            ).group(1)
            explanation = (
                "Added explicit MAX_SIZE comparison and wired helper to check."
            )
            human_comment = {
                "id": 9201,
                "body": (
                    f"@reviewsensei reassess finding {fp} commit {HEAD_A}\n"
                    'Evidence paths: ["src/b.py"]\n'
                    f"{explanation}"
                ),
                "user": {
                    "id": self.cluster.actor_id,
                    "login": self.cluster.actor_login,
                    "type": "User",
                },
                "author_association": "MEMBER",
                "created_at": "2026-11-29T02:00:00Z",
                "updated_at": "2026-11-29T02:00:00Z",
                "issue_url": f"https://127.0.0.1:{self.cluster.gh_port}/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}",
            }
            self.cluster.pr.comments.append(human_comment)
            return fp, human_comment

        explanation = "Added explicit MAX_SIZE comparison and wired helper to check."

        def make_part_provider(
            fp: str, seen_pieces: list[str]
        ) -> Callable[[dict[str, Any], int], dict[str, Any]]:
            def _script(req: dict[str, Any], _idx: int) -> dict[str, Any]:
                prompt = req["messages"][-1]["content"]
                payload = json.loads(prompt.split("\n", 1)[1])
                if "piece_sha256" in payload:
                    seen_pieces.append(payload["piece_sha256"])
                    return {
                        "piece_sha256": payload["piece_sha256"],
                        "coverage": "checked",
                        "read_excerpt": payload["exact_patch_part"][:24],
                        "observation": "needs_joint",
                    }
                return {
                    "group_sha256": payload["group_sha256"],
                    "reply_body": "Both files verified.",
                    "assessments": [
                        {
                            "fingerprint": fp,
                            "disposition": "addressed",
                            "rationale": "Both files confirm size check.",
                            "reply_excerpt": explanation,
                            "diff_excerpt": "+    if len(data) > MAX_SIZE:",
                            "path_witnesses": {
                                "src/a.py": "+    if len(data) > MAX_SIZE:",
                                "src/b.py": "+    x = check(x)",
                            },
                        }
                    ],
                }

            return _script

        # Sub-case A: Kill right after PATCH cursor claim (pending != None) before proof POST.
        fp_a, comment_a = setup_part_pr()
        pieces_a: list[str] = []
        self.cluster.provider_script = make_part_provider(fp_a, pieces_a)
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="PATCH",
                path_suffix="",
                process=proc,
                sig=_KILL_SIGNAL,
                record_predicate=lambda r: (
                    isinstance(r, ReassessmentPartRecord)
                    and r.record_id.endswith(":cursor")
                    and r.part_payload.get("pending") is not None
                ),
                after_accept=True,
            ),
            event_kind="issue_comment",
            comment=comment_a,
        )
        part_recs = self._records(ReassessmentPartRecord)
        self.assertTrue(any(r.record_id.endswith(":anchor") for r in part_recs))
        cursor_rec = next(r for r in part_recs if r.record_id.endswith(":cursor"))
        self.assertIsNotNone(cursor_rec.part_payload["pending"])
        calls_before = self.cluster.provider_calls

        rc_hold, held, _ = self._run_to_completion(
            event_kind="issue_comment", comment=comment_a
        )
        self.assertEqual(rc_hold, 1, held)
        self.assertEqual(
            held["diagnostic"], "v6_reassessment_part_dispatch_unconfirmed"
        )
        self.assertEqual(held["model_calls_started"], 0)
        self.assertEqual(self.cluster.provider_calls, calls_before)

        # Sub-case B: Fresh PR where SIGKILL lands after cursor confirmation of part 0
        # (len(confirmed) == 1, pending == None), before remaining parts / joint call.
        # Cold successor must skip already-confirmed piece 0 and finish joint assessment.
        self.tearDown()
        self.setUp()
        fp_b, comment_b = setup_part_pr()
        pieces_b: list[str] = []
        self.cluster.provider_script = make_part_provider(fp_b, pieces_b)
        self._run_until_killed(
            lambda proc: _ProcessKillHook(
                method="PATCH",
                path_suffix="",
                process=proc,
                sig=_KILL_SIGNAL,
                record_predicate=lambda r: (
                    isinstance(r, ReassessmentPartRecord)
                    and r.record_id.endswith(":cursor")
                    and len(r.part_payload.get("confirmed") or ()) == 1
                    and r.part_payload.get("pending") is None
                ),
                after_accept=True,
            ),
            event_kind="issue_comment",
            comment=comment_b,
        )
        first_piece = pieces_b[0]
        calls_after_confirm = len(pieces_b)
        self.assertEqual(calls_after_confirm, 1)

        rc_b_ok, done_b, _ = self._run_to_completion(
            event_kind="issue_comment", comment=comment_b
        )
        self.assertEqual((rc_b_ok, done_b["status"]), (0, "completed"), done_b)
        resumed_pieces = pieces_b[calls_after_confirm:]
        self.assertNotIn(
            first_piece,
            resumed_pieces,
            "Confirmed piece 0 must not be re-dispatched after cold crash",
        )
        self.assertEqual(done_b["check_conclusion"], "success")
        self.assertIsNotNone(done_b.get("approval_review_id"))


class V6ConcurrentAuthorityRaceTests(_Wave2BHarness):
    """Concurrent full-review, reply, and command races with changed source/authority."""

    def _single_finding_reply_setup(self) -> str:
        (fp,) = self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    path="src/a.py",
                    line=2,
                    body="Verify MAX_SIZE check.",
                    needs_human=True,
                ),
            )
        )
        explanation = "Added explicit MAX_SIZE check on input length."
        self.source_comment.update(id=801, body=f"@sensei {explanation}")
        self.provider.complete.return_value = ProviderResponse(
            text=json.dumps(
                {
                    "reply_body": "Verified MAX_SIZE check.",
                    "assessments": [
                        {
                            "fingerprint": fp,
                            "disposition": "addressed",
                            "rationale": explanation,
                            "reply_excerpt": explanation,
                            "diff_excerpt": "+    if len(data) > MAX_SIZE: raise ValueError('too big')",
                        }
                    ],
                }
            ),
            provider="fixture",
        )
        return fp

    def test_single_finding_untargeted_reply_vs_concurrent_rescan_cannot_activate_stale_clearance(
        self,
    ) -> None:
        fp = self._single_finding_reply_setup()
        original_resp = self.provider.complete.return_value

        def rescan_lands_during_provider(
            *_args: Any, **_kwargs: Any
        ) -> ProviderResponse:
            self._seed_review_envelope_and_thread(
                comments=(
                    ReviewComment(
                        path="src/a.py",
                        line=2,
                        body="Verify MAX_SIZE check.",
                        needs_human=True,
                    ),
                    ReviewComment(
                        path="src/b.py",
                        line=2,
                        body="Verify missing token check.",
                        needs_human=True,
                    ),
                ),
                suffix="rescan-newer",
            )
            return original_resp

        self.provider.complete.side_effect = rescan_lands_during_provider
        rc, out = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, out)
        self.assertEqual(
            out["diagnostic"], "v6_reassessment_target_result_unverified", out
        )
        self.assertEqual(
            out["post_delivery_diagnostics"],
            ["v6_reassessment_target_result_unverified"],
        )
        state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertNotIn(fp, state.reassessed_fingerprints_for_head(HEAD_A))
        self.assertFalse(any(t["isResolved"] for t in self.pr.review_threads))
        self.assertIsNone(out.get("approval_review_id"))

    def test_crashed_single_finding_reply_vs_interleaved_rescan_refuses_stale_clearance(
        self,
    ) -> None:
        self._single_finding_reply_setup()

        class StopBeforeMaintainerState(BaseException):
            pass

        original = self.pr.handle_app

        def crash_before_state(call: dict[str, Any]) -> Any:
            body = (call.get("body") or {}).get("body", "")
            if call["method"] == "POST" and any(
                isinstance(r, MaintainerStateRecord)
                for r in extract_v6_record_markers(body, strict=False)
            ):
                raise StopBeforeMaintainerState()
            return original(call)

        with (
            patch.object(self.pr, "handle_app", side_effect=crash_before_state),
            self.assertRaises(StopBeforeMaintainerState),
        ):
            self._invoke_cli("issue_comment")

        # Simulate a newer same-head rescan publishing while the reply recovery is pending.
        self._seed_review_envelope_and_thread(
            comments=(
                ReviewComment(
                    path="src/a.py",
                    line=2,
                    body="Verify MAX_SIZE check.",
                    needs_human=True,
                ),
            ),
            suffix="rescan-superseding",
        )
        rc, replayed = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, replayed)
        self.assertEqual(replayed["model_calls_started"], 0)
        self.assertEqual(
            replayed["diagnostic"], "v6_reassessment_target_result_unverified", replayed
        )
        state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertEqual(state.reassessed_fingerprints_for_head(HEAD_A), frozenset())
        self.assertFalse(any(t["isResolved"] for t in self.pr.review_threads))
        self.assertIsNone(replayed.get("approval_review_id"))

    def test_source_edit_and_authority_revocation_block_reply_and_command_activation(
        self,
    ) -> None:
        # Case A: Single-finding untargeted reply whose source comment is edited
        # after delivery before MaintainerStateRecord activation.
        fp = self._single_finding_reply_setup()
        original = self.pr.handle_app

        def edit_source_after_reply(call: dict[str, Any]) -> Any:
            resp = original(call)
            body = (call.get("body") or {}).get("body", "")
            if call["method"] == "POST" and "Verified MAX_SIZE check." in body:
                self.source_comment["body"] = "@sensei Edited after reply!"
                self.source_comment["updated_at"] = "2026-11-29T05:00:00Z"
            return resp

        with patch.object(self.pr, "handle_app", side_effect=edit_source_after_reply):
            rc, out = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 1, out)
        self.assertEqual(out["status"], "hold", out)
        self.assertEqual(out["diagnostic"], "v6_mention_skipped_edited_source", out)
        state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertNotIn(fp, state.reassessed_fingerprints_for_head(HEAD_A))
        self.assertIsNone(out.get("approval_review_id"))

        # Case B: Maintainer command (@reviewsensei dismiss) whose actor permission
        # is downgraded between admission and App write must fail closed without writing.
        self.tearDown()
        self.setUp()
        fp_cmd = self._single_finding_reply_setup()
        self.source_comment.update(
            id=802,
            body=f"@reviewsensei dismiss {fp_cmd} --reason accepted",
            created_at="2026-11-29T06:00:00Z",
            updated_at="2026-11-29T06:00:00Z",
        )
        self.actor_permission = "write"
        real_acquire = self.coordinator.acquire
        comments_before = len(self.pr.comments)

        def revoke_on_acquire(*args: Any, **kwargs: Any) -> Any:
            grant = real_acquire(*args, **kwargs)
            self.actor_permission = "read"
            return grant

        with patch.object(self.coordinator, "acquire", side_effect=revoke_on_acquire):
            rc_cmd, out_cmd = self._invoke_cli("issue_comment")
        self.assertEqual(rc_cmd, 1, out_cmd)
        self.assertEqual(out_cmd["status"], "hold")
        self.assertEqual(out_cmd["diagnostic"], "v6_rescan_permission_unverified")
        cmd_state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertEqual(cmd_state.disposed_fingerprints_for_head(HEAD_A), frozenset())
        self.assertEqual(
            [
                c
                for c in self.pr.comments[comments_before:]
                if any(
                    isinstance(r, MaintainerStateRecord)
                    for r in extract_v6_record_markers(c["body"])
                )
            ],
            [],
        )
        self.assertIsNone(out_cmd.get("approval_review_id"))

    def test_head_or_base_change_during_reply_and_command_blocks_stale_approval(
        self,
    ) -> None:
        # Case A: Head SHA moves during single-finding reply before MaintainerStateRecord.
        fp = self._single_finding_reply_setup()
        original = self.pr.handle_app

        def move_head_before_state(call: dict[str, Any]) -> Any:
            body = (call.get("body") or {}).get("body", "")
            if call["method"] == "POST" and "Verified MAX_SIZE check." in body:
                resp = original(call)
                self.pull["head"]["sha"] = HEAD_B
                self.pr.head_sha = HEAD_B
                self.broker_head_sha = HEAD_B
                return resp
            return original(call)

        with patch.object(self.pr, "handle_app", side_effect=move_head_before_state):
            rc, out = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 1, out)
        self.assertEqual(out["status"], "hold", out)
        self.assertEqual(out["diagnostic"], "v6_pr_head_mismatch", out)
        state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertNotIn(fp, state.reassessed_fingerprints_for_head(HEAD_A))
        self.assertFalse(any(r["state"] == "APPROVED" for r in self.pr.reviews))

        # Case B: Base SHA moves between command admission and App state write.
        self.tearDown()
        self.setUp()
        fp_cmd = self._single_finding_reply_setup()
        self.source_comment.update(
            id=803,
            body=f"@reviewsensei dismiss {fp_cmd} --reason accepted",
            created_at="2026-11-29T07:00:00Z",
            updated_at="2026-11-29T07:00:00Z",
        )
        real_acquire = self.coordinator.acquire
        comments_before = len(self.pr.comments)

        def move_base_on_acquire(*args: Any, **kwargs: Any) -> Any:
            grant = real_acquire(*args, **kwargs)
            self.pull["base"]["sha"] = "d" * 40
            return grant

        with patch.object(
            self.coordinator, "acquire", side_effect=move_base_on_acquire
        ):
            rc_base, out_base = self._invoke_cli("issue_comment")
        self.assertEqual(rc_base, 1, out_base)
        self.assertEqual(out_base["status"], "hold", out_base)
        self.assertEqual(out_base["diagnostic"], "v6_pr_base_mismatch", out_base)
        base_state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertEqual(base_state.disposed_fingerprints_for_head(HEAD_A), frozenset())
        self.assertEqual(
            [
                c
                for c in self.pr.comments[comments_before:]
                if any(
                    isinstance(r, MaintainerStateRecord)
                    for r in extract_v6_record_markers(c["body"])
                )
            ],
            [],
        )
        self.assertFalse(any(r["state"] == "APPROVED" for r in self.pr.reviews))


class V6OriginalRunThrottleRecoveryTests(_Wave2BHarness):
    """Original-run GitHub throttle recovery with live fencing and artifacts: none."""

    def setUp(self) -> None:
        super().setUp()
        self.start = self.now
        self.waits: list[float] = []
        self.calls: list[tuple[str, float]] = []
        (self.tmp / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\ngithub:\n  writes: true\n  reviews: auto-approve\n  artifacts: none\n",
            encoding="utf-8",
            newline="\n",
        )
        batches = tuple(
            V6PlannedBatch(
                f"batch-{i}",
                f"@@ -1 +1 @@\n-old\n+new{i}",
                str(i) * 64,
                32,
                (f"src/{i}.py",),
                (f"h{i}",),
                (f"h{i}",),
            )
            for i in (1, 2)
        )
        policy, configuration = self._trusted_digests()
        self.context = V6FreshAnalysisContext(
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            pr_title="Throttle fencing fixture",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            head_sha=HEAD_A,
            inventory_sha256="c" * 64,
            inventory=tuple(
                {
                    "path": b.paths[0],
                    "status": "modified",
                    "disposition": "text",
                    "hunk_ids": list(b.primary_hunk_ids),
                }
                for b in batches
            ),
            non_text_changes=(),
            policy_digest=policy,
            configuration_digest=configuration,
            max_provider_calls=2,
            planned_batches=batches,
            all_expected_hunk_ids=("h1", "h2"),
            sub_hunks_by_parent={},
            combined_diff_sha256="f" * 64,
            provider_name="fixture",
            model_name="fixture",
            review_deadline_seconds=900,
            service=type(
                "_Svc",
                (),
                {
                    "review": lambda _self, prompt, **_: (
                        self.calls.append((prompt.diff, self.now))
                        or ReviewResult(
                            summary="Checked",
                            comments=(),
                            provider="fixture",
                            model="fixture",
                            review_status="complete",
                        )
                    )
                },
            )(),
        )
        self.sandbox.enter_context(
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                side_effect=lambda **_: self.context,
            )
        )

    def _sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.now += seconds

    def _records(self, kind: type[Any]) -> list[Any]:
        return [
            r
            for c in self.pr.comments
            for r in extract_v6_record_markers(c["body"])
            if isinstance(r, kind)
        ]

    def _rerun(self, attempt: int) -> tuple[int, dict[str, Any]]:
        with (
            patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": str(attempt)}),
            patch.object(self.pr, "run_attempt", attempt),
        ):
            return self._invoke_cli("pull_request")

    def test_original_run_approval_throttle_preserves_calls_effect_ids_and_fences_stale_head(
        self,
    ) -> None:
        app = self.pr.handle_app

        def reserve_after_result(call: dict[str, Any]) -> Any:
            status, headers, body = app(call)
            if call["method"] == "POST" and any(
                isinstance(r, UnresolvedResultRecord)
                for r in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                return (
                    status,
                    {
                        "X-RateLimit-Remaining": "10",
                        "X-RateLimit-Reset": str(int(self.start) + 7200),
                    },
                    body,
                )
            return status, headers, body

        with patch.object(self.pr, "handle_app", side_effect=reserve_after_result):
            rc, first = self._invoke_cli("pull_request")
        self.assertEqual((rc, first["status"]), (0, "paused"), first)
        self.assertEqual(first["model_calls_started"], 2)
        self.assertEqual(first["operation_model_calls_total"], 2)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.pr.reviews, [])
        self.assertEqual(self.pr.check_runs, [])
        (ticket,) = self._records(GitHubThrottleCheckpoint)
        (saved_result,) = self._records(UnresolvedResultRecord)
        self.assertEqual(ticket.eligible_at, self.start + 7200)
        self.assertFalse(
            (self.tmp / ".reviewsensei").exists(),
            "artifacts: none must not create diagnostics directory",
        )

        # Live head fence: if head moves at wake on original-run attempt 2, refuse to
        # publish review/check/approval and preserve saved UnresolvedResultRecord.
        self.now = ticket.eligible_at
        with (
            patch.dict(self.pull["head"], {"sha": HEAD_B}),
            patch.object(self.pr, "head_sha", HEAD_B),
        ):
            rc_stale, stale = self._rerun(2)
        self.assertEqual(
            (rc_stale, stale["diagnostic"]), (1, "v6_lease_head_changed"), stale
        )
        self.assertEqual(self.pr.reviews, [])
        self.assertEqual(self.pr.check_runs, [])
        self.assertEqual(len(self.calls), 2)

        # Live writer fence: broker fence rejecting stale epoch blocks wake publication.
        self.store.rollback_blocked = False
        run_fn = V6PilotRunner.run

        def fail_broker_fence(runner: Any, config: Any, **kwargs: Any) -> Any:
            runner.broker_fence_verifier = lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": HEAD_A,
                "pr_state": "open",
                "active_writer_epoch": 999,
                "active_run_id": self.pr.run_id,
                "active_run_attempt": self.pr.run_attempt,
                "run_status": "in_progress",
                "verified_by_broker": True,
            }
            return run_fn(runner, config, **kwargs)

        with patch.object(V6PilotRunner, "run", fail_broker_fence):
            rc_fence, fenced = self._rerun(2)
        self.assertNotEqual(rc_fence, 0, fenced)
        self.assertEqual(self.pr.reviews, [])
        self.assertEqual(self.pr.check_runs, [])

        # Original run attempt 3 on matching live head + valid fence adopts
        # saved UnresolvedResultRecord with 0 extra model calls, publishes ONE
        # COMMENTED + ONE check + ONE APPROVE, and reaches IDLE cleanly.
        rc_ok, done = self._rerun(3)
        self.assertEqual((rc_ok, done["status"]), (0, "completed"), done)
        self.assertEqual(done["model_calls_started"], 0)
        self.assertEqual(done["operation_model_calls_total"], 2)
        (comment_rev,) = self.pr.reviews[:1]
        (check_run,) = self.pr.check_runs
        self.assertEqual(comment_rev["state"], "COMMENTED")
        self.assertEqual(check_run["conclusion"], "success")
        self.assertEqual(done["check_run_id"], check_run["id"])
        self.assertEqual(
            [(r["id"], r["state"]) for r in self.pr.reviews],
            [
                (comment_rev["id"], "COMMENTED"),
                (done["approval_review_id"], "APPROVED"),
            ],
        )
        self.assertEqual(self._records(UnresolvedResultRecord), [saved_result])
        self.assertEqual(len(self.calls), 2)
        self.assertFalse((self.tmp / ".reviewsensei").exists())

        # Attempt 4 on same live head coalesces without creating duplicate
        # reviews, checks, or provider calls.
        rc_replay, replay = self._rerun(4)
        self.assertEqual((rc_replay, replay["status"]), (0, "completed"), replay)
        self.assertEqual(self.pr.check_runs, [check_run])
        self.assertEqual(
            [(r["id"], r["state"]) for r in self.pr.reviews],
            [
                (comment_rev["id"], "COMMENTED"),
                (done["approval_review_id"], "APPROVED"),
            ],
        )
        self.assertEqual(len(self.calls), 2)

    def test_within_window_throttle_fences_checkpoint_write_and_preserves_deadline(
        self,
    ) -> None:
        app = self.pr.handle_app
        fence_head = HEAD_A

        def reserve_after_batch1(call: dict[str, Any]) -> Any:
            nonlocal fence_head
            status, headers, body = app(call)
            if call["method"] == "POST" and any(
                isinstance(r, BatchOutputRecord) and r.batch_id == "batch-1"
                for r in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                fence_head = HEAD_B
                return (
                    status,
                    {
                        "X-RateLimit-Remaining": "10",
                        "X-RateLimit-Reset": str(int(self.start) + 600),
                    },
                    body,
                )
            return status, headers, body

        # Stale broker head during checkpoint write refuses to persist GitHubThrottleCheckpoint.
        run_fn = V6PilotRunner.run

        def fence_head_moved(runner: Any, config: Any, **kwargs: Any) -> Any:
            runner.broker_fence_verifier = lambda _proof: {
                "repository_id": REPO_ID,
                "pull_request": PR_NUMBER,
                "pr_head_sha": fence_head,
                "pr_state": "open",
                "active_writer_epoch": self.store.lease_epoch,
                "active_run_id": self.pr.run_id,
                "active_run_attempt": self.pr.run_attempt,
                "run_status": "in_progress",
                "verified_by_broker": True,
            }
            return run_fn(runner, config, **kwargs)

        with (
            patch.object(self.pr, "handle_app", side_effect=reserve_after_batch1),
            patch.object(V6PilotRunner, "run", fence_head_moved),
        ):
            rc_fenced, fenced = self._invoke_cli("pull_request")
        self.assertEqual((rc_fenced, fenced["status"]), (1, "hold"), fenced)
        self.assertEqual(fenced["diagnostic"], "v6_stale_writer_head")
        self.assertEqual(self._records(GitHubThrottleCheckpoint), [])
        self.assertEqual(self.waits, [])

        # Reset PR and run valid within-window throttle recovery preserving batch-1 call
        # and original deadline.
        self.tearDown()
        self.setUp()
        app_valid = self.pr.handle_app

        def reserve_valid(call: dict[str, Any]) -> Any:
            status, headers, body = app_valid(call)
            if call["method"] == "POST" and any(
                isinstance(r, BatchOutputRecord) and r.batch_id == "batch-1"
                for r in extract_v6_record_markers(
                    (call.get("body") or {}).get("body", "")
                )
            ):
                return (
                    status,
                    {
                        "X-RateLimit-Remaining": "10",
                        "X-RateLimit-Reset": str(int(self.start) + 600),
                    },
                    body,
                )
            return status, headers, body

        observed_deadlines: list[int] = []
        orig_execute = V6RecoveryEngine._run_restartable_batch_analysis

        def observe_batches(engine: Any, **kwargs: Any) -> Any:
            observed_deadlines.append(int(self.now * 1000))
            return orig_execute(engine, **kwargs)

        with (
            patch.object(self.pr, "handle_app", side_effect=reserve_valid),
            patch.object(
                V6RecoveryEngine, "_run_restartable_batch_analysis", observe_batches
            ),
        ):
            rc, ok = self._invoke_cli("pull_request")
        self.assertEqual((rc, ok["status"]), (0, "completed"), ok)
        self.assertEqual(self.waits, [600])
        self.assertEqual(
            observed_deadlines, [int(self.start * 1000), int((self.start + 600) * 1000)]
        )
        self.assertEqual(ok["model_calls_started"], 2)
        self.assertEqual(ok["operation_model_calls_total"], 2)
        self.assertEqual([t for _, t in self.calls], [self.start, self.start + 600])
        self.assertEqual(len(self.pr.check_runs), 1)
        self.assertEqual(
            [r["state"] for r in self.pr.reviews], ["COMMENTED", "APPROVED"]
        )
        self.assertFalse((self.tmp / ".reviewsensei").exists())

    def test_context_loader_generic_error_persists_preplan_hold_and_recovers(
        self,
    ) -> None:
        from dataclasses import replace

        from review_sensei_github.v6_recovery_ledger import DurableHoldRecord

        from review_sensei.errors import ReviewInputError

        with (
            patch(
                "review_sensei_github.v6_recovery_engine.engine_takeover._utc_now_iso",
                return_value="2025-11-29T01:33:20Z",
            ),
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                side_effect=ReviewInputError(
                    "decision adapter requires explicit opt-in configuration"
                ),
            ),
        ):
            rc, held = self._invoke_cli("pull_request")
        self.assertEqual((rc, held["status"]), (1, "hold"), held)
        self.assertEqual(held["diagnostic"], "v6_pre_plan_failed_closed")
        self.assertEqual(held["model_calls_started"], 0)
        holds = self._records(DurableHoldRecord)
        self.assertEqual(len(holds), 1)
        self.assertEqual(holds[0].reason_code, "v6_pre_plan_failed_closed")
        self.assertEqual(holds[0].missing_evidence, ("pre_plan_execution_failed",))
        self.assertEqual(self.store.state, "RECONCILING")
        self.assertTrue(self.store.token_cleared)

        # New head recovers cleanly through standard pull_request flow.
        self.pull["head"]["sha"] = self.pr.head_sha = self.store.live_head_sha = HEAD_B
        self.pr.run_id += 1
        with (
            patch.dict(os.environ, {"GITHUB_RUN_ID": str(self.pr.run_id)}),
            patch(
                "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                return_value=replace(self.context, head_sha=HEAD_B),
            ),
        ):
            rc2, ok = self._invoke_cli("pull_request")
        self.assertEqual((rc2, ok["status"]), (0, "completed"), ok)


if __name__ == "__main__":
    unittest.main()
