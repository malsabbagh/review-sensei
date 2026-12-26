"""Run the signed workflow review step with installed packages and local transport fixtures."""

from __future__ import annotations

import base64
import hashlib
import importlib.metadata
import json
import math
import os
import re
import runpy
import signal
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote, urlsplit
from zipfile import ZipFile

_SOURCE_ROOT = Path(__file__).resolve().parents[2]


def _git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", str(repo), *args],
        stderr=subprocess.PIPE,
        env={
            "PATH": os.defpath,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            # Ancestry, package trees and workflow bytes must name the same objects.
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
        },
    )


def _changed_files(repo, base, head):
    files = []
    output = _git(
        repo,
        "--literal-pathspecs",
        "diff",
        "--name-status",
        "-z",
        "-M",
        base,
        head,
    )
    if output and not output.endswith(b"\0"):
        raise ValueError("truncated name-status record")
    entries = output.split(b"\0")
    index = 0
    while index < len(entries):
        status = entries[index]
        index += 1
        if not status:
            if index != len(entries):
                raise ValueError("malformed name-status record")
            break
        try:
            code = status.decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("malformed name-status record") from None
        if re.fullmatch(r"[AMDR][0-9]*", code) is None:
            raise ValueError(f"unsupported status in name-status record: {code!r}")
        names = []
        for _ in range(2 if code[0] == "R" else 1):
            if index >= len(entries) or not entries[index]:
                raise ValueError("truncated name-status record")
            try:
                names.append(entries[index].decode("utf-8"))
            except UnicodeDecodeError:
                raise ValueError("non-UTF8 path in name-status record") from None
            index += 1
        path = names[-1]
        diff = _git(
            repo,
            "--literal-pathspecs",
            "diff",
            "--no-ext-diff",
            "--no-color",
            "-M",
            base,
            head,
            "--",
            *names,
        ).decode("utf-8")
        lines = diff.splitlines()
        start = next(
            (i for i, line in enumerate(lines) if line.startswith("@@ ")), len(lines)
        )
        item = {
            "filename": path,
            "status": {"A": "added", "M": "modified", "D": "removed", "R": "renamed"}[
                code[0]
            ],
            "patch": "\n".join(lines[start:]),
        }
        if len(names) == 2:
            item["previous_filename"] = names[0]
        files.append(item)
    return files


def _git_reader(repo, original, git_reads=None, missing_blob_path=None):
    def read(call):
        path = urlsplit(call["path"]).path
        oid = path.rsplit("/", 1)[-1]
        if (
            missing_blob_path is not None
            and call["method"] == "GET"
            and path == missing_blob_path
        ):
            # The one permitted cold issue-comment fault hides exactly this
            # immutable object at its GitHub API path; every other object still
            # serves the checkout's real Git bytes.
            response = (404, {}, {"message": "Not Found"})
        elif "/compare/" in path:
            old, new = oid.split("...")
            merge_base = _git(repo, "merge-base", old, new).decode().strip()
            if "diff" in call["headers"].get("Accept", ""):
                response = (
                    200,
                    {},
                    _git(
                        repo,
                        "diff",
                        "--no-ext-diff",
                        "--no-color",
                        "-M",
                        merge_base,
                        new,
                    ).decode(),
                )
            else:
                response = (
                    200,
                    {},
                    {
                        "merge_base_commit": {"sha": merge_base},
                        "status": "identical" if old == new else "ahead",
                        "files": _changed_files(repo, merge_base, new),
                    },
                )
        elif "/git/trees/" in path:
            tree = []
            for entry in _git(repo, "ls-tree", "-r", "-z", oid).split(b"\0"):
                if not entry:
                    continue
                mode_type_sha, filename = entry.split(b"\t", 1)
                mode, object_type, sha = mode_type_sha.decode("ascii").split()
                tree.append(
                    {
                        "mode": mode,
                        "type": object_type,
                        "sha": sha,
                        "path": filename.decode("utf-8"),
                    }
                )
            response = (200, {}, {"sha": oid, "tree": tree, "truncated": False})
        elif "/git/blobs/" in path:
            blob = _git(repo, "cat-file", "blob", oid)
            response = (
                200,
                {},
                {
                    "sha": oid,
                    "size": len(blob),
                    "encoding": "base64",
                    "content": base64.b64encode(blob).decode(),
                },
            )
        else:
            return original(call)
        if git_reads is not None:
            git_reads.append(
                {"method": call["method"], "path": path, "status": response[0]}
            )
        return response

    read.git_reads = git_reads
    return read


def _budgeted_fixture_read(original):
    """Accept the installed feedback reader's bodiless, budgeted GET contract.

    The harness mock owns the authoritative PR, permission, comment and native
    state, but declares only ``token``. The installed publisher wraps it in a
    budgeted reader that also passes ``body`` and ``timeout_seconds``. Forward
    genuine reads to the same fixture handler so its responses and path checks
    stay authoritative, while writes and read bodies remain rejected.
    """

    def read(method, path, *, token, body=None, timeout_seconds=None):
        if method != "GET" or body is not None:
            raise AssertionError("qualified reads require a bodiless GET")
        if timeout_seconds is not None and (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise AssertionError("qualified reads require a positive timeout")
        return original(method, path, token=token)

    return read


def _app_writer(pr, original, events):
    def write(call):
        method = call["method"]
        path = urlsplit(call["path"]).path
        body = call["body"] or {}
        if method == "GET":
            return original(call)
        event = {"kind": "other", "method": method, "status": None, "path": path}
        events.append(event)
        status, headers, result = original(call)
        event["status"] = status
        if status >= 400:
            return status, headers, result
        if path.endswith("/reviews"):
            event.update(
                kind="review",
                event=body["event"],
                id=result["id"],
                commit_id=body["commit_id"],
            )
            for inline in body.get("comments", []):
                comment_id = pr._next_id
                pr._next_id += 1
                thread_id = f"thread-{comment_id}"
                root = {
                    "databaseId": comment_id,
                    "body": inline["body"],
                    "author": {"login": "reviewsensei", "__typename": "Bot"},
                    "originalCommit": {"oid": body["commit_id"]},
                    "pullRequestReview": {
                        "databaseId": result["id"],
                        "commit": {"oid": body["commit_id"]},
                    },
                }
                pr.review_threads.append(
                    {
                        "id": thread_id,
                        "isResolved": False,
                        "path": inline["path"],
                        "diffSide": inline["side"],
                        "originalLine": inline["line"],
                        "comments": {"nodes": [root]},
                    }
                )
                pr.review_comments.append(
                    {
                        **inline,
                        "id": comment_id,
                        "pull_request_review_id": result["id"],
                        "commit_id": body["commit_id"],
                        "original_commit_id": body["commit_id"],
                        "user": result["user"],
                        "performed_via_github_app": result["performed_via_github_app"],
                    }
                )
                events.append(
                    {
                        "kind": "inline_comment",
                        "id": comment_id,
                        "thread_id": thread_id,
                        "path": inline["path"],
                        "line": inline["line"],
                    }
                )
        elif path.endswith("/check-runs") or (
            method == "PATCH" and "/check-runs/" in path
        ):
            event.update(kind="check", id=result["id"], conclusion=body["conclusion"])
        elif "/issues/" in path and path.endswith("/comments"):
            event.update(kind="issue_comment", id=result["id"])
        elif path == "/graphql" and body["operationName"] == "ResolveReviewThread":
            event.update(
                kind="resolve_thread", thread_id=body["variables"]["input"]["threadId"]
            )
        return status, headers, result

    return write


def _accepted_boundary(call, event):
    """Ledger records are top-level PR issue comments, not inline replies or reviews."""
    if event["kind"] != "issue_comment":
        return event.get("event", event["kind"])
    from review_sensei_github.v6_recovery_ledger import (
        BatchOutputRecord,
        UnresolvedResultRecord,
        WriteIntentRecord,
        extract_v6_record_markers,
    )

    records = extract_v6_record_markers(call["body"]["body"], strict=False)
    if len(records) == 1:
        record = records[0]
        if isinstance(record, BatchOutputRecord):
            return "validated_batch_output"
        if isinstance(record, UnresolvedResultRecord):
            return "saved_result"
        if isinstance(record, WriteIntentRecord):
            return f"intent:{record.effect_kind}"
    return None


def _verify_candidate_source(archive, project, source_sha, source_repo):
    """Bind shipped code and resources to the declared Git commit, not its version."""
    if not isinstance(source_sha, str) or not re.fullmatch("[a-f0-9]{40}", source_sha):
        raise ValueError("candidate qualification requires an immutable source commit")
    if _git(source_repo, "cat-file", "-t", source_sha).strip() != b"commit":
        raise ValueError("candidate source must be a Git commit")
    package = project.replace("-", "_")
    prefix = (
        "src/"
        if project == "review-sensei"
        else "packages/python/review-sensei-github/src/"
    )
    tree = _git(
        source_repo, "ls-tree", "-rz", "--full-tree", source_sha, "--", prefix + package
    )
    expected = {}
    for row in tree.split(b"\0"):
        if row:
            meta, path = row.split(b"\t", 1)
            mode, kind, oid = meta.split()
            if mode not in (b"100644", b"100755") or kind != b"blob":
                raise ValueError("unexpected non-file in candidate package")
            expected[path.decode().removeprefix(prefix)] = oid.decode()

    # Both distributions ship their entire tracked package directory. Metadata
    # is covered by the independent archive pin and installed-byte check.
    def is_metadata(member):
        top, separator, _ = member.partition("/")
        return (
            separator and top.startswith(package + "-") and top.endswith(".dist-info")
        )

    members = [member for member in archive.namelist() if not is_metadata(member)]
    if not expected or sorted(members) != sorted(expected):
        raise ValueError(f"{project} members differ from candidate source")
    for member in members:
        data = archive.read(member)
        oid = hashlib.sha1(
            f"blob {len(data)}\0".encode() + data, usedforsecurity=False
        ).hexdigest()
        if oid != expected[member]:
            raise ValueError(f"{member} differs from candidate source")


def _qualification_artifacts(candidate_archives=None, source_sha=None):
    from tests.published_cli.v6_workflow_smoke import installed_digest

    # The signed workflow builds its own wheels. Pin every uncompressed member of
    # the public wheels so ZIP timestamps from a rebuild do not change the oracle.
    expected_members = {
        "review-sensei": "762a9ab0f81be3e45b458e000c91b7a03c29658fb1d9389a2ebb4967a1749332",
        "review-sensei-github": "180a6356c6772d43290871fdcdc5f3dc6ed00bf81893edc39406510f2267e319",
    }
    if candidate_archives is not None and set(candidate_archives) != set(
        expected_members
    ):
        raise ValueError("candidate qualification requires both exact wheel digests")
    artifacts = {}
    for name, expected in expected_members.items():
        dist = importlib.metadata.distribution(name)
        direct = urlsplit(
            json.loads(dist.read_text("direct_url.json") or "{}").get("url", "")
        )
        if direct.scheme != "file" or direct.netloc or not direct.path.endswith(".whl"):
            raise ValueError(f"install {name} from the selected local wheel")
        wheel = Path(unquote(direct.path))
        archive_digest = installed_digest(name, wheel)
        with ZipFile(wheel) as archive:
            if candidate_archives is None:
                digest = hashlib.sha256()
                for member in sorted(archive.namelist()):
                    digest.update(member.encode() + b"\0")
                    digest.update(hashlib.sha256(archive.read(member)).digest())
                if digest.hexdigest() != expected:
                    raise ValueError(f"{name} differs from the qualified release")
            else:
                if archive_digest != candidate_archives[name]:
                    raise ValueError(
                        f"{name} differs from the specified candidate archive"
                    )
                _verify_candidate_source(archive, name, source_sha, _SOURCE_ROOT)
            for member in archive.namelist():
                # Pip rewrites RECORD to include the installed console scripts.
                if member.endswith(".dist-info/RECORD"):
                    continue
                if dist.locate_file(member).read_bytes() != archive.read(member):
                    raise ValueError(f"installed wheel member differs: {name}/{member}")
        artifacts[name] = {"version": dist.version, "sha256": archive_digest}
    return artifacts


def _worker(request_file, mode, argv):
    # Import both installed distributions before making checkout-only test helpers available.
    import review_sensei_github
    from review_sensei_github import v6_workflow_event
    from review_sensei_github.v6_workflow_event import plan_workflow

    import review_sensei

    imports = [
        str(Path(pkg.__file__).resolve())
        for pkg in (review_sensei, review_sensei_github)
    ]
    if not all(
        Path(path).is_relative_to(Path(sys.prefix).resolve()) for path in imports
    ):
        raise AssertionError(
            "runner imported product code from outside the installed environment"
        )
    sys.path.append(str(Path(__file__).resolve().parents[2]))
    from tests.github.test_v6_one_writer_runner import _ScriptedTransport
    from tests.github.test_v6_wave2b_integration import _Wave2BHarness

    request = json.loads(request_file.read_text())
    issue_comment = request.get("issue_comment")
    artifacts = _qualification_artifacts(
        request.get("candidate_archives"), request["workflow_sha"]
    )
    run_env = dict(os.environ)
    repo, state_dir = Path(request["repo"]), Path(request["state_dir"])
    ledger = state_dir / "host.json"
    # Capture the installed registry before the inherited harness replaces it
    # with its canned provider factory. Cold issue_comment execution restores
    # it so the existing loopback-only qualification responder is used.
    real_registry = v6_workflow_event.default_registry
    h = _Wave2BHarness()
    h.setUp()
    try:
        if issue_comment is not None:
            h.source_comment.update(
                {"id": issue_comment["id"], "body": issue_comment["body"]}
            )
            h.actor_permission = issue_comment["permission"]
            run_env.update(
                {
                    "GITHUB_ACTOR": h.actor["login"],
                    "GITHUB_ACTOR_ID": str(h.actor["id"]),
                    "GITHUB_TRIGGERING_ACTOR": h.actor["login"],
                }
            )
        h.sandbox.enter_context(patch.dict(os.environ, run_env))
        h.sandbox.enter_context(
            patch(
                "socket.socket.connect", side_effect=AssertionError("network disabled")
            )
        )
        if ledger.is_file():
            state = json.loads(ledger.read_text())
            vars(h.pr).update(state["pr"])
            vars(h.store).update(state["coordinator"])
        head, base = request["head"], request["base"]
        h.store.workflow_sha = request["workflow_sha"]
        h.pr.head_sha = h.store.live_head_sha = h.pull["head"]["sha"] = head
        h.pr.base_sha = h.pull["base"]["sha"] = base
        h.pr.run_id = request["run_id"]
        h.files = _changed_files(repo, base, head)

        def write_event():
            if issue_comment is None:
                event = h._event("pull_request")
            else:
                event = h._event("issue_comment")
            event["action"] = request["event_action"]
            Path(os.environ["GITHUB_EVENT_PATH"]).write_text(json.dumps(event))

        if mode == "plan":
            write_event()
            plan_workflow()
            return
        if issue_comment is not None:
            write_event()

        from tests.qualification.v6_qualification_provider import install

        events = []
        git_reads = [] if issue_comment is not None else None
        fault = request.get("fault") or {}
        missing_blob = fault.get("missing_blob") if issue_comment is not None else None
        missing_blob_path = (
            f"/repos/{h.slug}/git/blobs/{missing_blob}"
            if isinstance(missing_blob, str)
            and re.fullmatch(r"[0-9a-f]{40}", missing_blob)
            else None
        )

        def checkpoint(rc, *, interrupted=None):
            # The two simulated remote services survive, not this runner's
            # workspace, process memory, provider inputs or bearer material.
            pr = {
                k: v
                for k, v in vars(h.pr).items()
                if k not in {"handle_wf", "handle_app"}
            }
            ignored = {"pr", "clock", "calls", "active_token"}
            coordinator = {k: v for k, v in vars(h.store).items() if k not in ignored}
            if interrupted is None and h.store.active_token is not None:
                raise AssertionError("qualification cannot leave an active writer")
            temp = ledger.with_suffix(".tmp")
            temp.write_text(json.dumps({"pr": pr, "coordinator": coordinator}))
            temp.replace(ledger)
            report_data = {
                "rc": rc,
                "interrupted": interrupted,
                "events": events,
                "pid": os.getpid(),
                "imports": imports,
                "artifacts": artifacts,
                "coordinator_calls": [path for path, _ in h.store.calls],
            }
            if git_reads is not None:
                report_data["git_reads"] = git_reads
            Path(request["report"]).write_text(json.dumps(report_data))

        if git_reads is None:
            read = _git_reader(repo, h.pr.handle_wf)
        else:
            read = _git_reader(
                repo,
                h.pr.handle_wf,
                git_reads,
                missing_blob_path=missing_blob_path,
            )
        original_write = h.pr.handle_app

        def permitted_write(call):
            if (
                fault.get("deny_review")
                and call["method"] == "POST"
                and urlsplit(call["path"]).path.endswith("/reviews")
                and (call.get("body") or {}).get("event") == fault["deny_review"]
            ):
                return (
                    403,
                    {"X-RateLimit-Remaining": "100"},
                    {"message": "Review publication denied"},
                )
            return original_write(call)

        write = _app_writer(h.pr, permitted_write, events)
        kill_after = fault.get("kill_after")
        advance_to = fault.get("advance_during_check_read")

        def crash_after_accepted_write(call):
            start = len(events)
            response = write(call)
            for entry in events[start:]:
                if (
                    entry.get("status") in (200, 201)
                    and _accepted_boundary(call, entry) == kill_after
                ):
                    # Only the fake GitHub service received success. The
                    # runner never sees this response or writes a receipt.
                    if h.store.state != "ACTIVE":
                        raise AssertionError("native effect without an active writer")
                    checkpoint(128 + signal.SIGKILL, interrupted=entry)
                    os.kill(os.getpid(), signal.SIGKILL)
                    raise AssertionError("SIGKILL did not interrupt the job")
            return response

        after_scan = fault.get("advance_after_thread_scan")

        def read_at_head_change(call):
            response = read(call)
            if (
                after_scan
                and h.pr.head_sha == head
                and (call.get("body") or {}).get("operationName")
                == "V6PostDeliveryThreads"
                and any(
                    e["kind"] == "review" and e["commit_id"] == head for e in events
                )
            ):
                # GitHub accepted this exact head for the read. Push a real later
                # commit before the caller can use the returned thread targets.
                _git(repo, "cat-file", "-e", f"{after_scan}^{{commit}}")
                h.pr.head_sha = h.store.live_head_sha = h.pull["head"]["sha"] = (
                    after_scan
                )
                events.append(
                    {
                        "kind": "head_advanced_after_thread_scan",
                        "old_head": head,
                        "new_head": after_scan,
                    }
                )
            if (
                advance_to
                and h.store.state == "RECONCILING"
                and h.store.token_cleared
                and h.pr.head_sha == head
                and urlsplit(call["path"]).path.endswith(f"/commits/{head}/check-runs")
                and response[0] == 200
                and response[2]["check_runs"]
            ):
                # The old run's inputs stay frozen; only the live PR advances.
                _git(repo, "cat-file", "-e", f"{advance_to}^{{commit}}")
                h.pr.head_sha = h.store.live_head_sha = h.pull["head"]["sha"] = (
                    advance_to
                )
                events.append(
                    {
                        "kind": "head_advanced_during_reconciliation",
                        "old_head": head,
                        "new_head": advance_to,
                        "old_check_ids": [
                            row["id"] for row in response[2]["check_runs"]
                        ],
                    }
                )
            return response

        effective_read = read_at_head_change if advance_to or after_scan else read
        h.sandbox.enter_context(patch.object(h.pr, "handle_wf", effective_read))
        h.sandbox.enter_context(
            patch.object(
                h.pr, "handle_app", crash_after_accepted_write if kill_after else write
            )
        )
        install(h.sandbox, request["scenario"], events)
        if issue_comment is not None:
            # The inherited harness answers cold Git reads with fixture objects
            # from unrelated paths and builds providers from a canned registry.
            # Cold issue_comment preparation and execution instead use the same
            # recording Git-backed workflow-token transport as the installed
            # qualification job, plus the installed provider registry behind the
            # existing loopback-only qualification responder.
            h.sandbox.enter_context(
                patch(
                    "review_sensei_github.v6_pilot_runner.UrllibGitHubTransport",
                    new=lambda *args, **kwargs: _ScriptedTransport(effective_read),
                )
            )
            h.sandbox.enter_context(
                patch(
                    "review_sensei_github.v6_workflow_event.default_registry",
                    new=real_registry,
                )
            )
            # The installed feedback publisher budgets authenticated reads
            # through this same workflow-token HTTP fixture. The inherited
            # mock serves the authoritative PR state but declares only a
            # token, so accept its bodiless, budgeted GET contract here while
            # still rejecting writes or read bodies.
            h.sandbox.enter_context(
                patch.object(
                    h.http.request,
                    "side_effect",
                    _budgeted_fixture_read(h._http_get),
                )
            )
        sys.argv = [request["launcher"], *argv]
        try:
            runpy.run_path(request["launcher"], run_name="__main__")
        except SystemExit as exc:
            rc = int(exc.code or 0)
        else:
            rc = 0
        checkpoint(rc)
        return rc
    finally:
        h.doCleanups()


def _validate_issue_comment(issue_comment):
    if not isinstance(issue_comment, dict):
        raise ValueError("issue_comment must be a mapping")
    comment_id = issue_comment.get("id")
    body = issue_comment.get("body")
    permission = issue_comment.get("permission")
    if (
        type(comment_id) is not int
        or comment_id <= 0
        or not isinstance(body, str)
        or not body.strip()
        or permission not in ("read", "write")
    ):
        raise ValueError(
            "issue_comment requires a positive integer id, a public command body, "
            "and read or write permission"
        )


class MixedIssueCommentAction(ValueError):
    """The qualifier was asked to combine two incompatible GitHub event shapes."""

    def __init__(self, action):
        self.action = action
        super().__init__(
            "event_action for an issue_comment job must be omitted or "
            f"'created'; got {action!r}"
        )


def _resolve_event_action(event_action, issue_comment):
    """Return the only valid action for the selected event shape.

    A pull_request job defaults to ``synchronize`` and keeps an explicit action
    such as ``opened``. An issue_comment job accepts only ``created``.
    """
    if issue_comment is not None:
        if event_action not in (None, "created"):
            raise MixedIssueCommentAction(event_action)
        return "created"
    if event_action is None:
        return "synchronize"
    # Match the pull_request triggers in the v6 caller and its event validator.
    if not isinstance(event_action, str) or event_action not in {
        "opened",
        "reopened",
        "synchronize",
        "ready_for_review",
    }:
        raise ValueError("unsupported event_action for a pull_request job")
    return event_action


def run_installed(
    *,
    launcher: Path,
    repo: Path,
    state_dir: Path,
    head: str,
    base: str,
    run_id: int,
    scenario: dict,
    workflow_sha: str,
    candidate_archives: dict[str, str] | None = None,
    event_action: str | None = None,
    fault: dict[str, str] | None = None,
    issue_comment: dict[str, int | str] | None = None,
    workspace: Path | None = None,
) -> dict:
    """Execute a planner and a runner process; keep the synthetic PR and coordinator between jobs.

    A pull_request job defaults to ``synchronize`` and keeps an explicit action
    such as ``opened``. An issue_comment job accepts only the ``created`` action.
    """
    if issue_comment is not None:
        _validate_issue_comment(issue_comment)
    event_action = _resolve_event_action(event_action, issue_comment)
    if fault:
        if set(fault) == {"kill_after"} and fault["kill_after"] in {
            "COMMENT",
            "REQUEST_CHANGES",
            "check",
            "APPROVE",
            "resolve_thread",
            "validated_batch_output",
            "saved_result",
            "intent:pr_review_publish",
            "intent:check_run",
            "intent:pr_approval_publish",
        }:
            if not hasattr(signal, "SIGKILL"):
                raise ValueError("the crash fixture requires a POSIX runner")
        elif set(fault) == {"deny_review"} and fault["deny_review"] in {
            "REQUEST_CHANGES",
            "APPROVE",
        }:
            pass
        elif fault == {"invalid_runner_input": "pull_request"}:
            pass
        elif (
            set(fault) in ({"advance_during_check_read"}, {"advance_after_thread_scan"})
            and re.fullmatch(r"[0-9a-f]{40}", next(iter(fault.values())))
            and next(iter(fault.values())) != head
        ):
            pass
        elif (
            issue_comment is not None
            and set(fault) == {"missing_blob"}
            and isinstance(fault["missing_blob"], str)
            and re.fullmatch(r"[0-9a-f]{40}", fault["missing_blob"])
        ):
            pass
        else:
            raise ValueError(
                "choose one known interruption or one different head at readback"
            )
    state_dir.mkdir(parents=True, exist_ok=True)
    launcher = launcher.absolute()
    # An actual workflow invocation selects its own Bash argv. The local shim installs
    # only the fixture transports before passing those exact arguments to the installed script.
    workflow = _git(
        _SOURCE_ROOT, "show", f"{workflow_sha}:.github/workflows/review-sensei-v6.yml"
    ).decode()
    _, step = workflow.split("      - name: Run ReviewSensei v6 review\n", 1)
    block = step.split("        run: |\n", 1)[1].split("\n      - name:", 1)[0]
    with tempfile.TemporaryDirectory() as scratch:
        job = Path(scratch)
        policy = job / "trusted-policy"
        policy.mkdir()
        (policy / ".reviewsensei.yml").write_bytes(
            _git(repo, "show", f"{base}:.reviewsensei.yml")
        )
        request = job / "request.json"
        report = job / "report.json"
        request.write_text(
            json.dumps(
                {
                    "repo": str(repo.absolute()),
                    "state_dir": str(state_dir.absolute()),
                    "head": head,
                    "base": base,
                    "run_id": run_id,
                    "scenario": scenario,
                    "workflow_sha": workflow_sha,
                    "candidate_archives": candidate_archives,
                    "event_action": event_action,
                    "issue_comment": issue_comment,
                    "launcher": str(launcher),
                    "report": str(report),
                    "fault": fault,
                }
            )
        )
        shim = job / "review-sensei-v6-venv/bin/review-sensei-github"
        shim.parent.mkdir(parents=True)
        shim.write_text(
            '#!/bin/sh\nexec "$FIXTURE_PYTHON" -I "$FIXTURE_DRIVER" "$FIXTURE_REQUEST" run "$@"\n'
        )
        shim.chmod(0o700)
        comment_job = issue_comment is not None
        event_kind = "issue_comment" if comment_job else "pull_request"
        head_ref = "refs/heads/main" if comment_job else "refs/pull/12/merge"
        env = {
            "PATH": os.defpath,
            "HOME": scratch,
            "RUNNER_TEMP": scratch,
            "GITHUB_WORKSPACE": scratch,
            "FIXTURE_PYTHON": str(launcher.with_name("python")),
            "FIXTURE_DRIVER": str(Path(__file__).resolve()),
            "FIXTURE_REQUEST": str(request),
            "GITHUB_EVENT_NAME": event_kind,
            "GITHUB_EVENT_PATH": str(job / "event.json"),
            "GITHUB_REF": head_ref,
            "GITHUB_RUN_ID": str(run_id),
            "GITHUB_OUTPUT": str(job / "outputs"),
            "GITHUB_STEP_SUMMARY": str(job / "summary"),
            "POLICY_ROOT": str(policy),
            "REPOSITORY": "octo/repo",
            "REPOSITORY_ID": "101",
            "PULL_REQUEST": "12",
            "HEAD_SHA": "" if comment_job else head,
            "REVIEW_SENSEI_WORKFLOW_SHA": workflow_sha,
            "EVENT_KIND": event_kind,
            "EFFECT_KIND": "pr_review_publish",
            "OPERATION_ID": "",
        }
        subprocess.run(
            [env["FIXTURE_PYTHON"], "-I", env["FIXTURE_DRIVER"], str(request), "plan"],
            cwd=repo,
            env=env,
            check=True,
            timeout=60,
        )
        plan = dict(
            row.split("=", 1) for row in (job / "outputs").read_text().splitlines()
        )
        if plan["head_sha"] != head or plan["enabled"] != "true":
            raise AssertionError(f"workflow did not enable this exact head: {plan}")
        if comment_job:
            env["HEAD_SHA"] = plan["head_sha"]
        env["V6_EXPECTED_PLAN_SHA"] = plan["plan_sha"]
        if fault == {"invalid_runner_input": "pull_request"}:
            env["PULL_REQUEST"] = "invalid-number"
        if workspace is not None:
            env["SENSEI_DIR"] = str(workspace.absolute())
        completed = subprocess.run(
            ["bash", "-c", textwrap.dedent(block)],
            cwd=repo,
            env=env,
            timeout=90,
            stdout=subprocess.DEVNULL,
        )
        if not report.is_file():
            completed.check_returncode()
        reported = json.loads(report.read_text())
        outcome_file = job / "v6-outcome.json"
        expected_exit = reported["rc"]
        if reported["interrupted"] is not None:
            if outcome_file.exists() or completed.returncode not in (
                expected_exit,
                -signal.SIGKILL,
            ):
                raise AssertionError("job did not die at the qualified effect boundary")
        elif expected_exit != completed.returncode:
            raise AssertionError("workflow step and installed CLI exit codes differ")
        if fault and fault.get("kill_after") and reported["interrupted"] is None:
            raise AssertionError(f"requested crash was not reached: {reported}")
        state = json.loads((state_dir / "host.json").read_text())
        return {
            **reported,
            "plan": plan,
            "outcome": json.loads(outcome_file.read_text())
            if outcome_file.exists()
            else None,
            "pr": state["pr"],
            "coordinator": state["coordinator"],
        }


if __name__ == "__main__":
    raise SystemExit(_worker(Path(sys.argv[1]), sys.argv[2], sys.argv[3:]))
