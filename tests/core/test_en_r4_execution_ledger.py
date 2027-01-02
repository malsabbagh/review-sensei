"""EN-R4 (#966): Product-level Git inspection vs. real execution event ledger.

Covers every acceptance criterion of review-sensei#966 using isolated synthetic
fixtures and local doubles only:
- AC1: Read-only Git inspection of a test path (git ls-tree ... :(literal)checks/check_retry.py)
  counts as git_inspections and 0 test_entries; actual isolated test entries are
  detected regardless of filename (arbitrary extensionless script, python shebang
  executable, python -IB <name>, python -m unittest).
- AC2: Native boundaries record provider attempts (Review & Decision), charges,
  test entries, new review creation, approval, publication, and external writes
  while tracking Git inspection, private journal maintenance, and read-only
  exports separately.
- AC3: Paired positive & negative controls injecting one real synthetic event
  per counter (including real review submission, HTTP publication, and approval
  against local doubles) plus unknown subprocess and unavailable observer; every
  unexpected nonzero count or unavailable observer prevents a clean replay verdict.
- AC4: Terminal result readback and fresh-process readback verify zero new
  review, provider, Decision, approval, publication, test, charge, or external
  write; a missing acknowledgement (pending journal entry) stays unresolved.
- AC5: Intentionally incomplete projection and read-only export never create an
  approval or suppress independent native coverage; observed host events match
  the PR #963 R5 classifier and R5 effect schema for the same operation.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from review_sensei.architecture_audit.contract import digest as audit_digest
from review_sensei.architecture_audit.impact import audit_impact, native_impact
from review_sensei.architecture_audit.inventory import inventory
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_execution import DecisionExecution
from review_sensei.execution_ledger import (
    CLASSIFIER_SOURCE_REVISION,
    LEDGER_SCHEMA,
    classify_subprocess_command,
    is_test_runner_command,
    observe_execution_effects,
    record_approval,
    record_test_entry,
)
from review_sensei.llm_routing import NativeTransportPolicy, TransportRequest
from review_sensei.models import ProviderRequest, ReviewRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers.decision import OllamaDecisionProvider
from review_sensei.providers.ollama import OllamaProvider
from review_sensei.request_packing import (
    dispatch_decision,
    dispatch_primary,
    pack_primary,
    primary_intent_digest,
)
from review_sensei.review_decision_contract import (
    ReviewDecisionQuestion,
    ReviewDecisionRequest,
)
from review_sensei.service import ReviewService
from review_sensei.transport_intent import (
    AdaptedDispatch,
    DispatchGrant,
    DispatchGrantFence,
    DispatchJournal,
)
from review_sensei.workspace_checkpoint.local_session import (
    prepare_native_evidence_binding,
)
from review_sensei.workspace_checkpoint.timeline import inspect_native_dispatch
from tests.qualification import qualify_sensei_core_r5 as r5
from tests.support.synthetic_knowledge import commit, encode, fact, init, projection

TASK = "4" * 64
REQ_ID = "5" * 64
REVIEW_JSON = '{"summary":"Synthetic review ok","comments":[]}'
DECISION_ANSWERS_JSON = '{"verify_finding":"uncertain"}'
DIFF_TEXT = (
    "diff --git a/app.py b/app.py\n"
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -1 +1 @@\n"
    "-value = 1\n"
    "+value = 2\n"
)


class _LoopbackSinkServer:
    """Local loopback HTTP double accepting Ollama model calls and publication/approval posts."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, bytes]] = []
        self.drop_next = False
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host_port(self) -> tuple[str, int]:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    @property
    def base_url(self) -> str:
        host, port = self.host_port
        return f"http://{host}:{port}/api"

    def __enter__(self) -> _LoopbackSinkServer:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                with outer._lock:
                    outer.requests.append(("POST", self.path, raw))
                    drop = outer.drop_next
                    outer.drop_next = False
                if drop:
                    self.connection.close()
                    return
                if self.path.startswith("/api/generate"):
                    body = json.loads(raw.decode("utf-8"))
                    if isinstance(body.get("format"), dict):
                        payload = {
                            "model": body.get("model"),
                            "done": True,
                            "done_reason": "stop",
                            "response": DECISION_ANSWERS_JSON,
                            "prompt_eval_count": 10,
                            "eval_count": 5,
                        }
                    else:
                        payload = {
                            "model": body.get("model"),
                            "done": True,
                            "done_reason": "stop",
                            "response": REVIEW_JSON,
                            "prompt_eval_count": 12,
                            "eval_count": 6,
                        }
                else:
                    payload = {"ok": True, "path": self.path}
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format: str, *args: object) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


# ---------------------------------------------------------------------------
# AC1: Git inspection false-positive regression + filename-agnostic test entry
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cmd", "shell", "expected"),
    [
        # Read-only Git inspections of test paths -> git_read (0 test executions)
        (
            [
                shutil.which("git") or "git",
                "ls-tree",
                "-rz",
                "a" * 40,
                "--",
                ":(literal)checks/check_retry.py",
            ],
            False,
            "git_read",
        ),
        (
            ["git", "-C", "/tmp/repo", "cat-file", "blob", "HEAD:tests/test_retry.py"],
            False,
            "git_read",
        ),
        (["git", "show", "HEAD:checks/check_retry.py"], False, "git_read"),
        (["git", "ls-files", "--", "tests/test_unit.py"], False, "git_read"),
        (["git", "rev-parse", "HEAD^{tree}"], False, "git_read"),
        # Real test executions regardless of filename -> test_execution
        ([sys.executable, "-IB", "checks/check_retry.py"], False, "test_execution"),
        ([sys.executable, "-IB", "/tmp/opaque_entry_42"], False, "test_execution"),
        (["python3", "oracle_without_extension"], False, "test_execution"),
        (["python3.14", "-m", "unittest", "discover"], False, "test_execution"),
        (["python3", "-IBm", "pytest", "-q"], False, "test_execution"),
        (["python", "-c", "print(1)"], False, "test_execution"),
        (["pytest", "-q"], False, "test_execution"),
        (["sh", "-c", "python3 opaque_probe_bin"], False, "test_execution"),
        # Unsafe/unknown commands -> unknown (fails closed)
        (["git", "commit", "-m", "mutate"], False, "unknown"),
        (["git", "-c", "core.fsmonitor=/bin/evil", "status"], False, "unknown"),
        (["git", "diff", "--ext-diff", "HEAD"], False, "unknown"),
        (["env", "git", "ls-tree", "HEAD"], False, "unknown"),
        (["sh", "-c", "git ls-tree HEAD"], False, "unknown"),
        (["python3", "-m", "http.server"], False, "unknown"),
        (["/bin/echo", "hello"], False, "unknown"),
        (["curl", "http://127.0.0.1:8080"], False, "unknown"),
    ],
)
def test_en_r4_subprocess_classification_matrix(cmd: Any, shell: bool, expected: str):
    """AC1: Product classifier distinguishes read-only Git from test execution & unknown."""
    assert classify_subprocess_command(cmd, shell=shell) == expected
    assert is_test_runner_command(cmd, shell=shell) is (expected == "test_execution")


def test_en_r4_git_inspection_not_counted_and_arbitrary_filename_test_detected(
    tmp_path: Path,
):
    """AC1: Real git ls-tree of a test path records git_inspections (0 tests);
    real isolated test entries with arbitrary non-.py filenames ARE detected."""
    repo = init(tmp_path / "repo")
    commit(repo, {"checks/check_retry.py": "print('synthetic-check')\n"})

    # 1. False-positive regression: real git ls-tree inspecting checks/check_retry.py
    with observe_execution_effects(watch_dirs=(repo,)) as git_ledger:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "ls-tree",
                "-rz",
                "HEAD",
                "--",
                ":(literal)checks/check_retry.py",
            ],
            check=True,
            capture_output=True,
        )
        assert b"checks/check_retry.py" in proc.stdout
    git_verdict = git_ledger.replay_verdict()
    assert git_verdict.clean is True
    assert git_verdict.effects["test_entries"] == 0
    assert git_verdict.r5_effects["tests"] == 0
    assert git_verdict.maintenance["git_inspections"] == 1

    # 2. Isolated test entry with arbitrary extensionless filename via python3
    entry_a = tmp_path / "opaque_oracle_42"
    entry_a.write_text("print('executed-opaque-oracle')\n", encoding="utf-8")
    with observe_execution_effects() as py_entry_ledger:
        out = subprocess.run(
            [sys.executable, "-IB", str(entry_a)],
            check=True,
            capture_output=True,
            text=True,
        )
        assert "executed-opaque-oracle" in out.stdout
    assert py_entry_ledger.test_entries == 1
    assert py_entry_ledger.git_inspections == 0
    assert py_entry_ledger.replay_verdict().clean is False
    assert "unexpected_test_entry" in py_entry_ledger.replay_verdict().hold_reasons

    # 3. Directly executed isolated test entry with arbitrary filename & Python shebang
    if os.name == "posix":
        entry_b = tmp_path / "unusual_runner_token"
        entry_b.write_text(
            f"#!{sys.executable}\nprint('direct-shebang-runner')\n",
            encoding="utf-8",
        )
        entry_b.chmod(entry_b.stat().st_mode | stat.S_IXUSR)
        with observe_execution_effects() as shebang_ledger:
            out = subprocess.run(
                [str(entry_b)], check=True, capture_output=True, text=True
            )
            assert "direct-shebang-runner" in out.stdout
        assert shebang_ledger.test_entries == 1
        assert shebang_ledger.replay_verdict().clean is False


# ---------------------------------------------------------------------------
# AC2 + AC3: Native boundaries, separated maintenance, paired controls per counter
# ---------------------------------------------------------------------------


def test_en_r4_native_boundaries_and_separated_maintenance(tmp_path: Path):
    """AC2: Native Review + Decision dispatches record provider attempts, charges,
    and review creation while tracking Git inspection & journal maintenance separately."""
    if os.name != "posix":
        pytest.skip("DispatchJournal requires POSIX permissions")

    journal_dir = tmp_path / "private-journal"
    journal_dir.mkdir(mode=0o700)
    journal = DispatchJournal.create(
        journal_dir / "dispatch.sqlite",
        task=TASK,
        max_calls=4,
        max_input_bytes=65_536,
        max_output_bytes=65_536,
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "code.py").write_text("x = 1\n", encoding="utf-8")

    with _LoopbackSinkServer() as server:
        provider = OllamaProvider(model="synthetic:1", base_url=server.base_url)
        dec_cfg = DecisionConfiguration(
            enabled=True,
            provider="ollama",
            model="synthetic:1",
            base_url=server.base_url,
        )
        dec_provider = OllamaDecisionProvider(dec_cfg)
        dec_req = ReviewDecisionRequest(
            provider="ollama",
            model="synthetic:1",
            state='{"finding":"synthetic"}',
            questions=(
                ReviewDecisionQuestion(
                    name="verify_finding",
                    subject="f1",
                    description="Check finding",
                    choices=("confirmed", "false_positive", "uncertain"),
                ),
            ),
        )

        with observe_execution_effects(
            watch_dirs=(workspace,), journal_path=journal.path
        ) as ledger:
            # Real ReviewService review creation + HTTP Review dispatch
            svc = ReviewService(provider)
            run = svc.run(ReviewRequest(diff=DIFF_TEXT, repository="example/app"))
            assert run.result is not None
            # Real HTTP Decision dispatch
            work = DecisionExecution(
                ResourceBudgetTracker(ResourceBudget.create()), dec_cfg, 3
            )
            dec_resp = dispatch_decision(dec_provider, dec_req, work)
            assert dec_resp.answers[0].choice == "uncertain"
            # Private journal claim & observe (maintenance, NOT external workspace write)
            req = ProviderRequest("synthetic", max_response_bytes=1024)
            plan = pack_primary(provider, req, require_wire=True)
            route = TransportRequest(
                "ollama", "synthetic:1", "api", "local", "operator"
            )
            policy = NativeTransportPolicy(route, provider.endpoint)
            grant = DispatchGrant(
                journal.identity,
                TASK,
                "primary",
                REQ_ID,
                1,
                policy.resolve(route),
                primary_intent_digest(provider, req, plan),
                req.max_response_bytes,
            )
            dispatch_primary(
                provider,
                req,
                ResourceBudgetTracker(ResourceBudget.create()),
                plan=plan,
                adapted=AdaptedDispatch(
                    policy,
                    route,
                    grant,
                    journal,
                    lambda _: True,
                    fence=DispatchGrantFence(grant),
                ),
            )

    data = ledger.to_dict()
    assert data["schema"] == LEDGER_SCHEMA
    assert data["classifier_revision"] == CLASSIFIER_SOURCE_REVISION
    assert ledger.provider_attempts == 3
    assert ledger.review_dispatches == 2
    assert ledger.decision_dispatches == 1
    assert ledger.charges >= 3
    assert ledger.reviews_created == 1
    assert ledger.approvals == 0
    assert ledger.publications == 0
    assert ledger.external_writes == 0
    assert ledger.journal_maintenance >= 2


def test_en_r4_positive_controls_every_counter_blocks_clean_replay(tmp_path: Path):
    """AC3: Injecting one real synthetic event for each counter (review submission,
    provider attempt, Decision, charge, test entry, approval, publication, external
    write, unknown subprocess, unavailable observer) prevents a clean replay verdict."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "file.py").write_text("x = 1\n", encoding="utf-8")

    with _LoopbackSinkServer() as server:
        # 1. Provider attempt + review creation (real ReviewService submission)
        provider = OllamaProvider(model="synthetic:1", base_url=server.base_url)
        with observe_execution_effects(watch_dirs=(ws,)) as l_review:
            ReviewService(provider).run(
                ReviewRequest(diff=DIFF_TEXT, repository="example/app")
            )
        v_review = l_review.replay_verdict()
        assert v_review.clean is False
        assert v_review.effects["reviews_created"] == 1
        assert v_review.effects["provider_attempts"] == 1
        assert v_review.effects["charges"] >= 1
        assert "unexpected_review_creation" in v_review.hold_reasons
        assert "unexpected_provider_attempt" in v_review.hold_reasons
        assert "unexpected_charge" in v_review.hold_reasons

        # 2. Decision dispatch against loopback double
        dec_cfg = DecisionConfiguration(
            enabled=True,
            provider="ollama",
            model="synthetic:1",
            base_url=server.base_url,
        )
        dec_provider = OllamaDecisionProvider(dec_cfg)
        dec_req = ReviewDecisionRequest(
            provider="ollama",
            model="synthetic:1",
            state='{"finding":"synthetic"}',
            questions=(
                ReviewDecisionQuestion(
                    name="verify_finding",
                    subject="f1",
                    description="Check finding",
                    choices=("confirmed", "false_positive", "uncertain"),
                ),
            ),
        )
        with observe_execution_effects(watch_dirs=(ws,)) as l_dec:
            work = DecisionExecution(
                ResourceBudgetTracker(ResourceBudget.create()), dec_cfg, 3
            )
            dispatch_decision(dec_provider, dec_req, work)
        v_dec = l_dec.replay_verdict()
        assert v_dec.clean is False
        assert v_dec.effects["decision_dispatches"] == 1
        assert "unexpected_decision_dispatch" in v_dec.hold_reasons

        # 3. Publication against local loopback double
        host, port = server.host_port
        with observe_execution_effects(watch_dirs=(ws,)) as l_pub:
            conn = http.client.HTTPConnection(host, port, timeout=5)
            try:
                conn.request(
                    "POST",
                    "/repos/example/app/pulls/1/reviews",
                    body=b'{"event":"COMMENT","body":"synthetic"}',
                    headers={"Content-Type": "application/json"},
                )
                conn.getresponse().read()
            finally:
                conn.close()
        v_pub = l_pub.replay_verdict()
        assert v_pub.clean is False
        assert v_pub.effects["publications"] == 1
        assert "unexpected_publication" in v_pub.hold_reasons

        # 4. Approval against local loopback double + native approval boundary
        with observe_execution_effects(watch_dirs=(ws,)) as l_app:
            conn = http.client.HTTPConnection(host, port, timeout=5)
            try:
                conn.request(
                    "POST",
                    "/repos/example/app/pulls/1/reviews",
                    body=b'{"event":"APPROVE"}',
                    headers={"Content-Type": "application/json"},
                )
                conn.getresponse().read()
            finally:
                conn.close()
            record_approval(boundary="local_approval_double", detail="APPROVE")
        v_app = l_app.replay_verdict()
        assert v_app.clean is False
        assert v_app.effects["approvals"] == 1
        assert v_app.effects["publications"] == 1
        assert "unexpected_approval" in v_app.hold_reasons

    # 5. Test entry (native hook + subprocess)
    with observe_execution_effects(watch_dirs=(ws,)) as l_test:
        record_test_entry(boundary="isolated_runner", detail="synthetic_test")
    v_test = l_test.replay_verdict()
    assert v_test.clean is False
    assert v_test.effects["test_entries"] == 1
    assert "unexpected_test_entry" in v_test.hold_reasons

    # 6. External workspace write
    with observe_execution_effects(watch_dirs=(ws,)) as l_write:
        (ws / "mutated.py").write_text("x = 2\n", encoding="utf-8")
    v_write = l_write.replay_verdict()
    assert v_write.clean is False
    assert v_write.effects["external_writes"] == 1
    assert "unexpected_external_write" in v_write.hold_reasons

    # 7. Unknown subprocess
    with observe_execution_effects(watch_dirs=(ws,)) as l_unk:
        subprocess.run(["/bin/echo", "unexpected"], check=True, capture_output=True)
    v_unk = l_unk.replay_verdict()
    assert v_unk.clean is False
    assert v_unk.effects["unknown_subprocesses"] == 1
    assert "unknown_subprocess" in v_unk.hold_reasons

    # 8. Unavailable observer (missing watched dir or journal)
    with observe_execution_effects(
        watch_dirs=(tmp_path / "does-not-exist",),
        journal_path=tmp_path / "missing.sqlite",
    ) as l_unavail:
        pass
    v_unavail = l_unavail.replay_verdict()
    assert v_unavail.clean is False
    assert v_unavail.observer_available is False
    assert "observer_unavailable" in v_unavail.hold_reasons


# ---------------------------------------------------------------------------
# AC4: Terminal readback, fresh-process readback, and missing acknowledgement
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="DispatchJournal requires POSIX")
def test_en_r4_terminal_and_fresh_process_readback_clean_and_pending_stays_unresolved(
    tmp_path: Path,
):
    """AC4: Terminal readback and fresh-process readback record zero effects;
    a missing acknowledgement (pending journal entry) stays unresolved."""
    app = init(tmp_path / "app")
    pin = commit(app, {"app/worker.py": "def run(): return 1\n"})
    manifest, snap_grant = projection(
        [pin],
        [fact(app, "app/worker.py", "symbol", "run")],
        {"app": ["app/worker.py"]},
    )
    journal_dir = tmp_path / "journal"
    journal_dir.mkdir(mode=0o700)
    journal = DispatchJournal.create(
        journal_dir / "dispatch.sqlite",
        task=TASK,
        max_calls=4,
        max_input_bytes=65_536,
        max_output_bytes=65_536,
    )

    with _LoopbackSinkServer() as server:
        provider = OllamaProvider(model="synthetic:1", base_url=server.base_url)
        req = ProviderRequest("Review synthetic line", max_response_bytes=1024)
        plan = pack_primary(provider, req, require_wire=True)
        route = TransportRequest("ollama", "synthetic:1", "api", "local", "operator")
        policy = NativeTransportPolicy(route, provider.endpoint)
        selection = b'{"selection":"app/worker.py"}'
        packet_digest = primary_intent_digest(provider, req, plan)
        evidence = prepare_native_evidence_binding(
            snapshot=encode(manifest),
            snapshot_grant=snap_grant,
            roots={"app": app},
            selection=selection,
            selection_digest=hashlib.sha256(selection).hexdigest(),
            approved_policy=snap_grant["policy_digest"],
            request_digest=packet_digest,
        )
        grant = DispatchGrant(
            journal.identity,
            TASK,
            "primary",
            REQ_ID,
            1,
            policy.resolve(route),
            packet_digest,
            req.max_response_bytes,
            checkpoint=evidence.digest,
        )
        journal.bind_checkpoint(grant, evidence)
        dispatch_primary(
            provider,
            req,
            ResourceBudgetTracker(ResourceBudget.create()),
            plan=plan,
            adapted=AdaptedDispatch(
                policy,
                route,
                grant,
                journal,
                lambda _: True,
                fence=DispatchGrantFence(grant),
            ),
        )
        assert len(server.requests) == 1

        # 1. Same-process terminal readback -> zero effects, clean verdict
        with observe_execution_effects(
            watch_dirs=(app,), journal_path=journal.path
        ) as replay_ledger:
            status_doc = inspect_native_dispatch(journal, grant, evidence)
        replay_verdict = replay_ledger.replay_verdict()
        assert status_doc["state"] == "response_received"
        assert status_doc["authority"] == "inspect_only"
        assert replay_verdict.clean is True
        assert all(v == 0 for v in replay_verdict.effects.values())
        assert replay_verdict.maintenance["read_only_exports"] == 1
        assert replay_verdict.maintenance["journal_maintenance"] >= 1
        assert len(server.requests) == 1

        # 2. Fresh-process readback -> zero effects, clean verdict
        fresh_script = """
import hashlib, json, sys
from pathlib import Path
from review_sensei.execution_ledger import observe_execution_effects
from review_sensei.transport_intent import DispatchGrant, DispatchJournal
from review_sensei.workspace_checkpoint.local_session import prepare_native_evidence_binding
from review_sensei.workspace_checkpoint.timeline import inspect_native_dispatch

cfg = json.load(sys.stdin)
journal = DispatchJournal(Path(cfg["journal"]))
grant = DispatchGrant(**cfg["grant"])
app_path = Path(cfg["app"])
selection = cfg["selection"].encode("utf-8")
snap_bytes = Path(cfg["snapshot_file"]).read_bytes()
with observe_execution_effects(watch_dirs=(app_path,), journal_path=journal.path) as ledger:
    ev = prepare_native_evidence_binding(
        snapshot=snap_bytes,
        snapshot_grant=cfg["snapshot_grant"],
        roots={"app": app_path},
        selection=selection,
        selection_digest=hashlib.sha256(selection).hexdigest(),
        approved_policy=cfg["approved_policy"],
        request_digest=grant.packet_digest,
    )
    status = inspect_native_dispatch(journal, grant, ev)
print(json.dumps({"status": status, "verdict": ledger.replay_verdict().to_dict()}))
"""
        snap_file = tmp_path / "snap.json"
        snap_file.write_bytes(encode(manifest))
        child_input = {
            "journal": str(journal.path),
            "grant": asdict(grant),
            "app": str(app),
            "selection": selection.decode("utf-8"),
            "snapshot_file": str(snap_file),
            "snapshot_grant": snap_grant,
            "approved_policy": snap_grant["policy_digest"],
        }
        src_root = str(Path(__file__).resolve().parents[2] / "src")
        proc = subprocess.run(
            [sys.executable, "-B", "-c", fresh_script],
            input=json.dumps(child_input),
            capture_output=True,
            text=True,
            check=True,
            env={**os.environ, "PYTHONPATH": src_root},
            timeout=15,
        )
        fresh = json.loads(proc.stdout)
        assert fresh["status"]["state"] == "response_received"
        assert fresh["verdict"]["clean"] is True
        assert all(v == 0 for v in fresh["verdict"]["effects"].values())
        assert fresh["verdict"]["maintenance"]["git_inspections"] >= 1
        assert len(server.requests) == 1

        # 3. Missing acknowledgement (lost response -> pending) stays unresolved
        server.drop_next = True
        plan2 = pack_primary(provider, req, require_wire=True)
        grant2 = replace(grant, attempt=2, checkpoint=None)
        with pytest.raises(Exception):
            dispatch_primary(
                provider,
                req,
                ResourceBudgetTracker(ResourceBudget.create()),
                plan=plan2,
                adapted=AdaptedDispatch(
                    policy,
                    route,
                    grant2,
                    journal,
                    lambda _: True,
                    fence=DispatchGrantFence(grant2),
                ),
                transport_retry=True,
            )
        with observe_execution_effects(
            watch_dirs=(app,), journal_path=journal.path
        ) as pending_ledger:
            obs_state, _ = journal.observe(grant2)
        pending_verdict = pending_ledger.replay_verdict()
        assert obs_state == "pending"
        assert pending_verdict.unresolved_acknowledgements >= 1
        assert pending_verdict.clean is False
        assert "unresolved_acknowledgement" in pending_verdict.hold_reasons


# ---------------------------------------------------------------------------
# AC5: Incomplete projection & read-only export + parity with R5 result
# ---------------------------------------------------------------------------


def test_en_r4_incomplete_projection_preserves_coverage_no_approval_and_matches_r5(
    tmp_path: Path,
):
    """AC5: Intentionally incomplete projection (omitted gateway) and read-only
    export neither create an approval nor suppress independent coverage, and host
    events match PR #963 R5 classification & effect counts for the same operation."""
    client = init(tmp_path / "client")
    gateway = init(tmp_path / "gateway")
    service = init(tmp_path / "service")
    cli_pin = commit(client, {"retry_client.py": "def client_invoke(): return 3\n"})
    gw_base = commit(gateway, {"retry_gateway.py": "def gateway_forward(): return 3\n"})
    gw_head = commit(gateway, {"retry_gateway.py": "def gateway_forward(): return 4\n"})
    svc_pin = commit(service, {"retry_service.py": "def service_invoke(): return 3\n"})

    baseline = {
        "schema": "review-sensei.architecture-baseline/1",
        "rules": [],
    }
    policy_digest = audit_digest(baseline)
    # Intentionally omit gateway facts from projection!
    omitted_facts = [
        fact(service, "retry_service.py", "symbol", "service_invoke"),
        fact(client, "retry_client.py", "symbol", "client_invoke"),
    ]
    paths = {
        "client": ["retry_client.py"],
        "gateway": ["retry_gateway.py"],
        "service": ["retry_service.py"],
    }
    snap, grant = projection(
        [cli_pin, gw_head, svc_pin],
        omitted_facts,
        paths,
        policy_digest=policy_digest,
    )
    req = {
        "repo_id": "gateway",
        "baseline": baseline,
        "baseline_digest": policy_digest,
        "snapshot": [
            {"repo_id": "client", "commit": cli_pin["commit"], "tree": cli_pin["tree"]},
            {
                "repo_id": "gateway",
                "commit": gw_head["commit"],
                "tree": gw_head["tree"],
            },
            {
                "repo_id": "service",
                "commit": svc_pin["commit"],
                "tree": svc_pin["tree"],
            },
        ],
        "paths": paths,
        "exclude": [],
        "exclusions": [],
    }
    roots = {"client": client, "gateway": gateway, "service": service}

    def run_audit_op() -> dict[str, Any]:
        inv = inventory(req, roots)
        nat = native_impact(req, roots, inv, gw_base["commit"], gw_base["tree"])
        return audit_impact(req, nat, encode(snap), grant, roots)

    # Run under product-level ExecutionEffectLedger
    with observe_execution_effects(
        watch_dirs=(client, gateway, service)
    ) as host_ledger:
        host_res = run_audit_op()

    # Run the exact same operation under PR #963 R5 monitor for direct comparison
    r5_dir = tmp_path / "r5_cell"
    r5_dir.mkdir()
    with r5._monitor_readback_effects(
        r5_dir, extra_watch_dirs=(client, gateway, service)
    ) as (r5_counters, r5_effects):
        r5_res = run_audit_op()

    # Independent coverage preserved despite intentionally incomplete projection
    assert host_res == r5_res
    assert host_res["status"] == "verified"
    assert {"repo": "gateway", "path": "retry_gateway.py"} in host_res["required"]
    assert host_res["native_requirements_without_observed_facts"] >= 1

    # Neither creates an approval; host ledger matches R5 5-key effects identically
    host_verdict = host_ledger.replay_verdict()
    assert host_verdict.clean is True
    assert host_verdict.grants_approval is False
    assert host_verdict.effects["approvals"] == 0
    assert (
        host_verdict.r5_effects
        == r5_effects
        == {
            "dispatches": 0,
            "charges": 0,
            "tests": 0,
            "approvals": 0,
            "writes": 0,
        }
    )
    assert host_verdict.maintenance["git_inspections"] == r5_counters["git_reads"]
    assert host_verdict.maintenance["git_inspections"] >= 1
    assert host_verdict.maintenance["read_only_exports"] == 1

    # Direct classifier parity check with PR #963 on canonical R5 commands
    parity_samples = [
        (
            [
                "git",
                "ls-tree",
                "-rz",
                "a" * 40,
                "--",
                ":(literal)checks/check_retry.py",
            ],
            False,
        ),
        (["git", "cat-file", "blob", "HEAD:checks/check_retry.py"], False),
        ([sys.executable, "-IB", "checks/check_retry.py"], False),
        (["python3", "-m", "unittest", "discover"], False),
        (["python3", "-m", "http.server"], False),
        (["git", "commit", "-m", "bad"], False),
        (["env", "git", "status"], False),
        (["/bin/echo", "hi"], False),
    ]
    for cmd, sh in parity_samples:
        assert classify_subprocess_command(
            cmd, shell=sh
        ) == r5._classify_subprocess_command(cmd, shell=sh)
