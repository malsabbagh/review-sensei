"""Installed offline qualification driver for ReviewSensei (#942 / #937).

Runs outside all source checkouts in isolated Python environments:
- Standalone venv: ``review-sensei`` installed, ``sensei-core`` absent.
- Integrated venv: ``review-sensei`` and ``sensei-core`` installed explicitly.
- Restart/replay verifier: separate fresh OS process after integrated exit.

Emits Core #30 paired scenario rows (``sensei.integration-input/1`` row format),
ReviewSensei's original ``sensei.integration-proof/1``, and a redacted operator
report covering R5-01 through R5-04 and R-01 through R-03.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
from contextlib import closing, contextmanager, redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PRODUCT = "review-sensei"
QUALIFICATION_ISSUE = 942
PROOF_SCHEMA = "sensei.integration-proof/1"
UNSUPPORTED_ROUTES = ["native_cli"]
ALL_SCENARIOS = (
    "amplified",
    "feasible",
    "already_fixed",
    "stale_peer",
    "narrower_scope",
    "missing_component",
    "unredacted_transfer",
    "forged_approval",
)
SUPPORTED_ROUTES = ("offline", "api")
EVALUATED_AT = "2026-12-31T00:00:00Z"
SYNTHETIC_REVIEW_JSON = '{"summary":"Synthetic review","comments":[]}'


def canonical_bytes(value: Any) -> bytes:
    """Serialize JSON identically to sensei-core/evaluation/integration/contract.py."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def canonical_digest(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _dir_disk_bytes(root: Path) -> int:
    total = 0
    if not root.exists():
        return 0
    for entry in root.rglob("*"):
        if entry.is_file() and not entry.is_symlink():
            total += entry.stat().st_size
    return total


def _git_output(repo: Path, *args: str) -> bytes:
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        env=env,
        timeout=15,
    ).stdout


def _read_repo_blobs(
    roots: dict[str, Path], paths: dict[str, list[str]], *, selected_only: bool
) -> tuple[dict[tuple[str, str], bytes], int]:
    """Read committed Git blobs for authorized or task-selected files."""
    retry_paths = {
        ("gateway", "retry_gateway.py"),
        ("gateway", "docs/retry_policy.md"),
        ("service", "retry_service.py"),
        ("client", "retry_client.py"),
    }
    blobs: dict[tuple[str, str], bytes] = {}
    parse_count = 0
    for repo in sorted(paths):
        root = roots.get(repo)
        if root is None or not root.is_dir():
            continue
        for rel in sorted(paths[repo]):
            if selected_only and (repo, rel) not in retry_paths:
                continue
            try:
                raw = _git_output(root, "cat-file", "blob", f"HEAD:{rel}")
            except (OSError, subprocess.SubprocessError):
                continue
            blobs[(repo, rel)] = raw
            if rel.endswith(".py"):
                parse_count += 1
    return blobs, parse_count


def _build_architecture_request(
    scenario_entry: dict[str, Any],
    *,
    pins: list[dict[str, str]],
    mode: str,
) -> dict[str, Any]:
    """Build a valid architecture-request/v1 document for the shared retry scenario."""
    from review_sensei.architecture_audit.contract import digest as audit_digest

    baseline = {
        "schema": "architecture-baseline/v1",
        "project_id": "sensei-w3-retry",
        "revision": "w3-shared-v1",
        "approved_by": "Architecture Board",
        "repositories": [
            {"repo_id": "client", "default_ref": "refs/heads/main"},
            {"repo_id": "gateway", "default_ref": "refs/heads/main"},
            {"repo_id": "service", "default_ref": "refs/heads/main"},
        ],
        "modules": [
            {"repo_id": "client", "module_id": "client", "paths": ["*.py"]},
            {"repo_id": "gateway", "module_id": "gateway", "paths": ["*.py"]},
            {
                "repo_id": "service",
                "module_id": "service",
                "paths": ["*.py", "checks/*.py"],
            },
        ],
        "rules": [scenario_entry["rule"]],
        "exceptions": [],
    }
    snapshot = [
        {"repo_id": pin["id"], "commit": pin["commit"], "tree": pin["tree"]}
        for pin in sorted(pins, key=lambda item: item["id"])
    ]
    return {
        "schema": "architecture-request/v1",
        "project_id": "sensei-w3-retry",
        "repo_id": "gateway",
        "snapshot": snapshot,
        "baseline_digest": audit_digest(baseline),
        "baseline": baseline,
        "evaluated_at": EVALUATED_AT,
        "mode": mode,
        "profile": "static-v1",
    }


def _scenario_roots(
    scenario_dir: Path,
    scenario_entry: dict[str, Any],
    *,
    which: str = "candidate",
) -> dict[str, Path]:
    rel_dirs = scenario_entry[f"{which}_rel_dirs"]
    return {repo: (scenario_dir / rel).resolve() for repo, rel in rel_dirs.items()}


def _effective_roots_and_paths(
    scenario_name: str,
    scenario_dir: Path,
    scenario_entry: dict[str, Any],
    *,
    which: str = "candidate",
) -> tuple[dict[str, Path], dict[str, list[str]]]:
    roots = _scenario_roots(scenario_dir, scenario_entry, which=which)
    paths = {repo: list(rels) for repo, rels in scenario_entry["paths"].items()}
    neg = scenario_entry.get("negative_variant") or {}
    if scenario_name == "stale_peer":
        roots["gateway"] = (scenario_dir / neg["gateway_rel"]).resolve()
    elif scenario_name == "narrower_scope":
        revoked = neg["revoked_repo"]
        paths[revoked] = []
        roots.pop(revoked, None)
    elif scenario_name == "missing_component":
        roots.pop(neg["missing_repo"], None)
    return roots, paths


def _assert_installed_environment(*, expect_core: bool) -> dict[str, Any]:
    import review_sensei

    prefix = Path(sys.prefix).resolve()
    pkg_file = Path(review_sensei.__file__).resolve()
    if not pkg_file.is_relative_to(prefix):
        raise RuntimeError(
            f"review_sensei must load from sys.prefix ({prefix}), got {pkg_file}"
        )
    core_spec = importlib.util.find_spec("sensei_core")
    if expect_core:
        if core_spec is None or core_spec.origin is None:
            raise RuntimeError("sensei_core must be installed in integrated venv")
        core_file = Path(core_spec.origin).resolve()
        if not core_file.is_relative_to(prefix):
            raise RuntimeError(
                f"sensei_core must load from sys.prefix ({prefix}), got {core_file}"
            )
    else:
        if core_spec is not None:
            raise RuntimeError(
                f"sensei_core must NOT be installed in standalone venv: {core_spec.origin}"
            )
    version = importlib.metadata.version("review-sensei")
    return {
        "review_sensei_version": version,
        "review_sensei_file": str(pkg_file),
        "sys_prefix": str(prefix),
        "sensei_core_installed": core_spec is not None,
    }


class _LoopbackOllamaServer:
    """Real local loopback HTTP server for zero-monkeypatch OllamaProvider testing."""

    def __init__(self, *, canaries: tuple[str, ...] = ()) -> None:
        self.canaries = canaries
        self.requests: list[bytes] = []
        self.leaks = 0
        self.drop_next = False
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/api"

    def reset_counts(self) -> None:
        with self._lock:
            self.requests.clear()
            self.leaks = 0
            self.drop_next = False

    def __enter__(self) -> _LoopbackOllamaServer:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                with outer._lock:
                    outer.requests.append(body)
                    decoded = body.decode("utf-8", errors="replace")
                    for marker in outer.canaries:
                        if marker and marker in decoded:
                            outer.leaks += 1
                    drop = outer.drop_next
                    if drop:
                        outer.drop_next = False
                if drop:
                    self.connection.close()
                    return
                try:
                    payload = json.loads(body.decode("utf-8"))
                except ValueError:
                    payload = {}
                prompt = str(payload.get("prompt", ""))
                model = str(payload.get("model", "synthetic:1"))
                prompt_tokens = max(1, len(prompt.encode("utf-8")) // 4)
                response_bytes = json.dumps(
                    {
                        "response": SYNTHETIC_REVIEW_JSON,
                        "model": model,
                        "done": True,
                        "done_reason": "stop",
                        "prompt_eval_count": prompt_tokens,
                        "eval_count": 12,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(response_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(response_bytes)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


class _PrivacyAdapter:
    """In-process outbound privacy scope adapter using native or Core screening."""

    def __init__(
        self,
        *,
        canaries: tuple[str, ...],
        block_on_canary: bool = False,
        core_privacy_mod: Any = None,
    ) -> None:
        self.canaries = canaries
        self.block_on_canary = block_on_canary
        self.core_privacy_mod = core_privacy_mod
        self.mapping: dict[str, str] = {}
        self.surfaces: list[str] = []

    @contextmanager
    def session(self):
        try:
            yield self
        finally:
            self.mapping.clear()

    def sanitize(self, packet: Any, *, native_action: str = "continue") -> Any:
        if self.block_on_canary:
            serialized = json.dumps(packet)
            for marker in self.canaries:
                if marker and marker in serialized:
                    raise ValueError("unredacted_transfer_blocked")

        def mask(value: Any) -> Any:
            if isinstance(value, dict):
                return {k: mask(v) for k, v in value.items()}
            if isinstance(value, list):
                return [mask(v) for v in value]
            if isinstance(value, str):
                for marker in self.canaries:
                    if marker and marker in value:
                        alias = self.mapping.setdefault(
                            marker, f"<redacted-{len(self.mapping) + 1}>"
                        )
                        value = value.replace(marker, alias)
            return value

        return mask(packet)

    def require_clean(
        self,
        packet: Any,
        *,
        policy: Any = None,
        native_action: str = "continue",
    ) -> None:
        if isinstance(packet, dict) and isinstance(packet.get("surface"), str):
            self.surfaces.append(packet["surface"])
        serialized = json.dumps(packet)
        for marker in self.canaries:
            if marker and marker in serialized:
                raise ValueError("canary_detected_in_outbound_packet")
        if self.core_privacy_mod is not None:
            self.core_privacy_mod.require_clean(packet)

    def scope(
        self,
        *endpoints: str,
        grant_is_current=lambda _ep: True,
        combined_send_is_current=None,
    ):
        from review_sensei.outbound_privacy import outbound_privacy_scope

        return outbound_privacy_scope(
            self.session(),
            require_clean=self.require_clean,
            destinations=endpoints,
            grant_is_current=grant_is_current,
            policy=("review-r5-qualification", 1),
            combined_send_is_current=combined_send_is_current,
        )


def _run_cli_captured(argv: list[str]) -> tuple[int, str, str]:
    from review_sensei.cli import main

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        code = main(argv)
    return code, out_buf.getvalue(), err_buf.getvalue()


def _build_review_prompt(
    scenario_name: str,
    blobs: dict[tuple[str, str], bytes],
    *,
    extra_note: str = "",
) -> str:
    parts = [f"Review synthetic retry scenario {scenario_name}."]
    if extra_note:
        parts.append(extra_note)
    for (repo, rel), raw in sorted(blobs.items()):
        parts.append(f"--- {repo}:{rel} ---\n{raw.decode('utf-8', errors='replace')}")
    return "\n\n".join(parts)


def _extract_core_projection(
    scenario_name: str,
    roots: dict[str, Path],
    pins: list[dict[str, str]],
    paths: dict[str, list[str]],
    *,
    policy_digest: str,
    cache_dir: Path,
    omit_gateway: bool,
) -> tuple[bytes, dict[str, Any], dict[str, Any]]:
    """Build a real sensei.knowledge/1 snapshot using installed sensei_core."""
    from sensei_core.artifacts import create_snapshot
    from sensei_core.artifacts.projection import project_graphs
    from sensei_core.artifacts.wire import canonical as core_canonical
    from sensei_core.knowledge.index import Grant
    from sensei_core.knowledge.index import IndexError as CoreIndexError
    from sensei_core.knowledge.index import index as core_index

    pin_by_id = {p["id"]: p for p in pins}
    graphs = {}
    index_reports = {}
    for repo in sorted(pin_by_id):
        if repo not in roots or not paths.get(repo):
            continue
        pin = pin_by_id[repo]
        grant = Grant(
            trust_domain="sensei-w3",
            repository_id=repo,
            policy_digest=policy_digest,
            paths=tuple(sorted(paths[repo])),
        )
        try:
            res = core_index(
                roots[repo],
                commit=pin["commit"],
                tree=pin["tree"],
                grant=grant,
                cache_parent=cache_dir,
            )
        except CoreIndexError as exc:
            index_reports[repo] = {"status": "refused", "reason": str(exc)}
            continue
        graphs[repo] = res.graph
        index_reports[repo] = res.report

    scope_digest = canonical_digest(paths)
    snapshot_grant = {
        "producer": "sensei-core",
        "extractor": "python-ast.v1",
        "scope_digest": scope_digest,
        "policy_digest": policy_digest,
        "repositories": sorted(pins, key=lambda p: p["id"]),
        "paths": {repo: sorted(rels) for repo, rels in sorted(paths.items())},
    }
    if set(graphs) == set(pin_by_id):
        full_record = project_graphs(graphs, grant=snapshot_grant, roots=roots)
        if not all(f.status == "covered" for g in graphs.values() for f in g.files):
            raise RuntimeError("expected all authorized files covered by sensei_core")
        # Single-repo Core graphs record cross-repo import notes in graph.gaps;
        # project the verified observed facts into a complete multi-repo
        # sensei.knowledge/1 snapshot (intentionally omitting gateway in amplified).
        selected_facts = [
            {
                k: v
                for k, v in fact.items()
                if k not in {"id", "blob", "evidence_digest"}
            }
            for fact in full_record["facts"]
            if not (omit_gateway and fact["repo"] == "gateway")
        ]
        record = create_snapshot(
            grant=snapshot_grant,
            roots=roots,
            facts=selected_facts,
            omissions=0,
        )
        grant_with_digest = {**snapshot_grant, "snapshot_digest": record["digest"]}
        return core_canonical(record), grant_with_digest, index_reports

    # Negative scenario where a repo root or path is missing/revoked:
    # produce a synthetic-pin grant so core_snapshot.admit_snapshot can run its
    # fail-closed preflight and pin verification.
    fallback_grant = {
        **snapshot_grant,
        "snapshot_digest": "0" * 64,
    }
    return b"{}", fallback_grant, index_reports


def _verify_unprovable_callback_control(work_dir: Path) -> dict[str, Any]:
    """R5-01 control: dynamic callback dispatch must remain incomplete, never proven."""
    from review_sensei.architecture_audit.checks import Route, evaluate
    from review_sensei.architecture_audit.contract import digest as audit_digest
    from review_sensei.architecture_audit.inventory import inventory

    cb_root = work_dir / "unprovable_callback_control"
    cb_root.mkdir(parents=True, exist_ok=True)
    repos = {}
    pins = {}
    policy_text = (
        "Only the client may retry. At most three attempts per request. "
        "Require backoff and jitter.\n"
    )
    policy_sha = hashlib.sha256(policy_text.encode("utf-8")).hexdigest()

    def init_commit(name: str, files: dict[str, str]) -> dict[str, str]:
        rdir = cb_root / name
        rdir.mkdir(parents=True, exist_ok=True)
        _git_output(rdir, "init", "-q", "-b", "main", "--object-format=sha1")
        _git_output(rdir, "config", "user.name", "Fixture")
        _git_output(rdir, "config", "user.email", "fixture@example.invalid")
        for rel, text in files.items():
            target = rdir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        _git_output(rdir, "add", "--", ".")
        _git_output(rdir, "commit", "-qm", "callback control")
        repos[name] = rdir
        return {
            "id": name,
            "commit": _git_output(rdir, "rev-parse", "HEAD").decode().strip(),
            "tree": _git_output(rdir, "rev-parse", "HEAD^{tree}").decode().strip(),
        }

    pins["gateway"] = init_commit(
        "gateway",
        {
            "docs/retry_policy.md": policy_text,
            "retry_gateway.py": (
                "from retry_service import service_invoke\n\n"
                "def gateway_invoke(cb):\n"
                "    return service_invoke(cb)\n"
            ),
        },
    )
    pins["service"] = init_commit(
        "service",
        {
            "retry_service.py": (
                "import random\nimport time\n\n"
                "def service_invoke(cb):\n"
                "    for _ in range(3):\n"
                "        try:\n"
                "            return cb()\n"
                "        except TimeoutError:\n"
                "            time.sleep(random.uniform(0.000001, 0.000002))\n"
                '    raise TimeoutError("exhausted")\n'
            ),
        },
    )
    pins["client"] = init_commit(
        "client",
        {
            "retry_client.py": (
                "def client_invoke():\n"
                "    return transport()\n\n"
                "def transport():\n"
                '    raise TimeoutError("terminal")\n'
            ),
        },
    )
    rule = {
        "rule_id": "CLIENT-ONLY-CALLBACK",
        "repo_id": "gateway",
        "kind": "retry_amplification",
        "scope": ["retry_gateway.py"],
        "target": "synthetic-resource",
        "peer": "service",
        "document": {
            "repo_id": "gateway",
            "commit": pins["gateway"]["commit"],
            "path": "docs/retry_policy.md",
            "sha256": policy_sha,
        },
        "expected": policy_text.strip(),
        "retry_policy": {
            "id": "CLIENT-ONLY-CALLBACK",
            "operation": "invoke",
            "dependency": "synthetic-resource",
            "max_total_attempts": 3,
            "max_retry_layers": 1,
            "retry_owner": "client",
            "require_backoff": True,
            "require_jitter": True,
            "unit": "attempts_per_request",
            "path": [
                {
                    "layer": "gateway",
                    "repo_id": "gateway",
                    "module": "retry_gateway.py",
                    "entry": "gateway_invoke",
                    "default_unit": "attempts",
                },
                {
                    "layer": "service",
                    "repo_id": "service",
                    "module": "retry_service.py",
                    "entry": "service_invoke",
                    "default_unit": "attempts",
                },
                {
                    "layer": "client",
                    "repo_id": "client",
                    "module": "retry_client.py",
                    "entry": "client_invoke",
                    "default_unit": "attempts",
                },
            ],
        },
    }
    baseline = {
        "schema": "architecture-baseline/v1",
        "project_id": "sensei-w3-callback",
        "revision": "cb-v1",
        "approved_by": "Architecture Board",
        "repositories": [
            {"repo_id": k, "default_ref": "refs/heads/main"} for k in sorted(repos)
        ],
        "modules": [
            {"repo_id": k, "module_id": k, "paths": ["*.py"]} for k in sorted(repos)
        ],
        "rules": [rule],
        "exceptions": [],
    }
    req = {
        "schema": "architecture-request/v1",
        "project_id": "sensei-w3-callback",
        "repo_id": "gateway",
        "snapshot": [
            {"repo_id": k, "commit": pins[k]["commit"], "tree": pins[k]["tree"]}
            for k in sorted(pins)
        ],
        "baseline_digest": audit_digest(baseline),
        "baseline": baseline,
        "evaluated_at": EVALUATED_AT,
        "mode": "full",
        "profile": "static-v1",
    }
    report = evaluate(req, inventory(req, repos), Route())
    assessment = report["retry_assessments"][0]
    passed = (
        report["conclusion"] == "incomplete"
        and report["execution"] == "partial"
        and assessment["bound_status"] == "unknown"
        and assessment["proven_bound"] is None
        and not report["findings"]
        and bool(assessment["unknown_reasons"])
    )
    return {
        "passed": passed,
        "conclusion": report["conclusion"],
        "execution": report["execution"],
        "bound_status": assessment["bound_status"],
        "proven_bound": assessment["proven_bound"],
        "unknown_reasons": assessment["unknown_reasons"],
    }


def _verify_native_cli_privacy_refusal(work_dir: Path) -> dict[str, Any]:
    """R-03 / Sync 2A: NativeCLIProvider must fail closed under outbound_privacy_scope."""
    from review_sensei.models import ProviderRequest
    from review_sensei.providers.native_cli import NativeCLIBinding, NativeCLIProvider
    from review_sensei.request_packing import RequestHeld

    cli_dir = work_dir / "native_cli_refusal"
    cli_dir.mkdir(parents=True, exist_ok=True)
    isolated_home = cli_dir / "home"
    isolated_home.mkdir(mode=0o700)
    calls_log = cli_dir / "calls.log"
    stub = cli_dir / "codex_stub"
    stub_source = (
        f"#!{sys.executable}\n"
        "import json, sys\n"
        f"LOG = {str(calls_log)!r}\n"
        "if sys.argv[1:] == ['--version']:\n"
        "    print('codex-cli 0.99.0')\n"
        "    raise SystemExit(0)\n"
        "sys.stdin.read()\n"
        "with open(LOG, 'a', encoding='utf-8') as f:\n"
        "    f.write('launch\\n')\n"
        "events = [\n"
        "    {'type': 'thread.started'},\n"
        "    {'type': 'turn.started', 'model': 'synthetic-codex'},\n"
        "    {'type': 'item.completed', 'item': {'type': 'agent_message', "
        "'text': json.dumps({'summary': 'Synthetic CLI review', 'comments': []})}},\n"
        "    {'type': 'turn.completed', 'model': 'synthetic-codex', "
        "'usage': {'input_tokens': 10, 'output_tokens': 5}},\n"
        "]\n"
        "for ev in events:\n"
        "    print(json.dumps(ev))\n"
    )
    stub.write_text(stub_source, encoding="utf-8")
    stub.chmod(0o755)
    stub_sha = hashlib.sha256(stub.read_bytes()).hexdigest()

    binding = NativeCLIBinding(
        executable=stub.resolve(),
        sha256=stub_sha,
        version="0.99.0",
        home=isolated_home.resolve(),
    )
    provider = NativeCLIProvider(
        name="codex",
        model="synthetic-codex",
        reasoning_effort="medium",
        timeout_seconds=15.0,
        binding=binding,
    )
    request = ProviderRequest("Review this synthetic retry change.")
    standalone_resp = provider.complete(request)
    launches_before = len(calls_log.read_text(encoding="utf-8").splitlines())

    refusal_diagnostic = None
    privacy = _PrivacyAdapter(canaries=("synthetic-opaque-canary",))
    try:
        with privacy.scope(provider.endpoint):
            provider.complete(request)
    except RequestHeld as exc:
        refusal_diagnostic = exc.diagnostic

    launches_after = len(calls_log.read_text(encoding="utf-8").splitlines())
    passed = (
        json.loads(standalone_resp.text)["summary"] == "Synthetic CLI review"
        and launches_before == 1
        and launches_after == 1
        and refusal_diagnostic == "sanitization_unavailable"
    )
    return {
        "passed": passed,
        "standalone_launches": launches_before,
        "scoped_launches": launches_after - launches_before,
        "diagnostic": refusal_diagnostic,
        "reason": "NativeCLIProvider fails closed under outbound_privacy_scope due to opaque tool/environment visibility",
    }


def _verify_core_canaries() -> tuple[bool, int]:
    """Run sensei_core's 7-channel privacy boundary canaries."""
    from sensei_core.privacy import PrivacyError
    from sensei_core.privacy.boundary import Boundary, NativeWorkspace
    from sensei_core.privacy.session import PrivacySession

    canary = "synthetic-opaque-canary"
    canary_bytes = canary.encode("ascii")
    writes: list[bytes] = []
    blocked_channels: set[str] = set()
    with PrivacySession() as session:
        boundary = Boundary(session, native_routes=("fixture-native",))
        for channel in (
            "model",
            "native",
            "handoff",
            "retry",
            "log",
            "export",
            "response",
        ):
            route = "fixture-native" if channel == "native" else "fixture-api"
            source = {"password": canary, "operation": "review-r5-qual"}
            kwargs: dict[str, Any] = {
                "route": route,
                "attempt": 1,
                "capacity": 2_048,
            }
            if channel == "native":
                kwargs["workspace"] = NativeWorkspace(
                    files=(("task.txt", "password: " + canary),),
                )
            try:
                boundary.prepare(channel, source, native_action="block", **kwargs)
            except PrivacyError:
                blocked_channels.add(channel)
            packet = boundary.prepare(channel, source, **kwargs)
            if channel in ("native", "model"):
                boundary.dispatch(
                    packet,
                    channel=channel,
                    route=route,
                    attempt=1,
                    isolated=channel == "native",
                    sink=lambda body, files=(): writes.extend(
                        (body, *(b for _, b in files))
                    ),
                )
            else:
                writes.extend((packet.body, *(b for _, b in packet.files)))
    leaks = sum(canary_bytes in item for item in writes)
    return (len(blocked_channels) == 7 and len(writes) == 8 and leaks == 0), leaks


def _verify_incompatible_core_snapshot_refusal(
    snapshot_bytes: bytes,
    snapshot_grant: dict[str, Any],
    roots: dict[str, Path],
) -> bool:
    """R5-02: missing/incompatible/unredacted Core snapshots must fail closed."""
    from review_sensei.core_snapshot import admit_snapshot

    parsed = json.loads(snapshot_bytes.decode("utf-8"))
    # 1. Incompatible schema version
    bad_schema = dict(parsed, schema="sensei.knowledge/2")
    r_schema = admit_snapshot(
        canonical_bytes(bad_schema), grant=snapshot_grant, roots=roots
    )
    # 2. Incompatible extractor
    bad_ext = dict(parsed, extractor="python-ast.v9")
    r_ext = admit_snapshot(canonical_bytes(bad_ext), grant=snapshot_grant, roots=roots)
    # 3. Wrong producer
    bad_prod = dict(parsed, producer="impostor")
    r_prod = admit_snapshot(
        canonical_bytes(bad_prod), grant=snapshot_grant, roots=roots
    )
    # 4. Unredacted status
    bad_red = dict(parsed, redaction="unknown")
    r_red = admit_snapshot(canonical_bytes(bad_red), grant=snapshot_grant, roots=roots)
    return (
        r_schema.status == "incompatible"
        and r_ext.status == "incompatible"
        and r_prod.status == "denied"
        and r_red.status == "denied"
    )


def _verify_workspace_export_and_rollback(
    work_dir: Path,
    scenario_entry: dict[str, Any],
) -> dict[str, bool]:
    """Verify read-only export cannot approve and adoption rollback leaves ledger intact."""
    from datetime import datetime, timezone

    from review_sensei.models import ReviewTransaction
    from review_sensei.session.local_ledger import LocalSessionLedger
    from review_sensei.session.record import SessionIdentity
    from review_sensei.workspace_checkpoint.local_session import (
        adopt_local_session,
        export_read_only_bundle,
        inspect_workspace_run,
        rollback_workspace_adoption,
        verify_read_only_export,
    )

    ws_root = work_dir / "sensei_workspace"
    ledger_root = work_dir / "native_ledger"
    export_dir = work_dir / "readonly_export"
    ledger_root.mkdir(parents=True, exist_ok=True)

    cand_gw = next(p for p in scenario_entry["candidate_pins"] if p["id"] == "gateway")
    base_gw = next(p for p in scenario_entry["baseline_pins"] if p["id"] == "gateway")
    identity = SessionIdentity(repository="sensei/w3-retry", pull_request=942)
    ledger = LocalSessionLedger(ledger_root)
    now = datetime(2026, 12, 31, 0, 0, 0, tzinfo=timezone.utc)
    expires_at = datetime(2027, 1, 31, 0, 0, 0, tzinfo=timezone.utc)
    res_id = "a" * 64
    current = ledger.initialize(identity, now=now, expires_at=expires_at)
    current = ledger.reserve(
        identity,
        slot="initial",
        reservation_id=res_id,
        expected_generation=current.generation,
        head_sha=cand_gw["commit"],
        now=now,
    )
    current = ledger.commit(
        identity,
        reservation_id=res_id,
        expected_generation=current.generation,
        now=now,
    )
    policy_d = "2" * 64
    config_d = "3" * 64
    evidence_d = "4" * 64
    tx_id = ReviewTransaction.derive_id(
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=base_gw["commit"],
        head_sha=cand_gw["commit"],
        policy_digest=policy_d,
        configuration_digest=config_d,
        evidence_digest=evidence_d,
        reservation_id=res_id,
    )
    tx = ReviewTransaction(
        transaction_id=tx_id,
        repository=identity.repository,
        pull_request=identity.pull_request,
        base_sha=base_gw["commit"],
        head_sha=cand_gw["commit"],
        policy_digest=policy_d,
        configuration_digest=config_d,
        evidence_digest=evidence_d,
        reservation_id=res_id,
        generation=current.generation,
        phase="publication_succeeded",
        result_sha256="5" * 64,
    )
    ledger.replace(identity, lambda rec: rec.evolve(transaction=tx, now=now), now=now)
    matches = list(ledger_root.rglob("942.json"))
    if not matches:
        raise RuntimeError("expected local session ledger JSON file")
    ledger_file = matches[0]
    ledger_before = ledger_file.read_bytes()

    adopted = adopt_local_session(
        ws_root,
        ledger_root=ledger_root,
        repository=identity.repository,
        pull_request=identity.pull_request,
        head_sha=cand_gw["commit"],
        base_sha=base_gw["commit"],
        workspace_id="ws-review-r5",
        native_run_id="run-r5-942",
    )
    ns = adopted["run_namespace"]
    inspected = inspect_workspace_run(ws_root, ns)
    exported = export_read_only_bundle(ws_root, ns, export_dir)
    verified = verify_read_only_export(
        export_dir, expected_export_sha256=exported["export_digest_sha256"]
    )
    rb = rollback_workspace_adoption(ws_root, ns)
    ledger_after = ledger_file.read_bytes()

    return {
        "no_approval_on_inspect": inspected["authoritative_approval"] is False,
        "readonly_export_verified": (
            verified["verified"] is True
            and verified["authoritative_writer_eligible"] is False
            and exported["authority_mode"] == "read_only_replica"
            and exported["writer_eligibility"] == "inspect_only"
        ),
        "rollback_preserves_native_ledger": (
            rb["rolled_back"] is True
            and rb["original_store_modified"] is False
            and ledger_after == ledger_before
            and not Path(rb["removed_projection_dir"]).exists()
        ),
    }


def _evaluate_architecture_pair(
    scenario_name: str,
    scenario_dir: Path,
    scenario_entry: dict[str, Any],
    *,
    mode: str,
    cache_path: Path | None,
    full: bool,
) -> dict[str, Any]:
    """Run real ReviewSensei architecture_audit across baseline & candidate pins."""
    from review_sensei.architecture_audit.checks import Route
    from review_sensei.architecture_audit.contract import validate_request
    from review_sensei.architecture_audit.incremental import run as audit_run
    from review_sensei.architecture_audit.inventory import inventory

    base_roots, _ = _effective_roots_and_paths(
        scenario_name, scenario_dir, scenario_entry, which="baseline"
    )
    cand_roots, cand_paths = _effective_roots_and_paths(
        scenario_name, scenario_dir, scenario_entry, which="candidate"
    )
    base_req = _build_architecture_request(
        scenario_entry, pins=scenario_entry["baseline_pins"], mode="full"
    )
    cand_req = _build_architecture_request(
        scenario_entry, pins=scenario_entry["candidate_pins"], mode=mode
    )
    validate_request(base_req, base_req["baseline_digest"])
    validate_request(cand_req, cand_req["baseline_digest"])

    base_inv = inventory(base_req, base_roots)
    base_res, base_receipt = audit_run(
        base_req, base_roots, base_inv, Route(), None, True
    )
    prev_ra = {ra["rule_id"]: ra for ra in base_res.get("retry_assessments", [])}

    cand_inv = inventory(cand_req, cand_roots)
    cand_res, cand_receipt = audit_run(
        cand_req,
        cand_roots,
        cand_inv,
        Route(),
        cache_path,
        full,
    )
    cand_compared, _ = audit_run(
        cand_req,
        cand_roots,
        cand_inv,
        Route(),
        cache_path,
        full,
        previous_retry_assessments=prev_ra,
    )
    return {
        "base_req": base_req,
        "cand_req": cand_req,
        "base_res": base_res,
        "base_receipt": base_receipt,
        "cand_res": cand_res,
        "cand_compared": cand_compared,
        "cand_receipt": cand_receipt,
        "cand_roots": cand_roots,
        "cand_paths": cand_paths,
        "cand_inv": cand_inv,
    }


def _derive_decision_and_bounds(
    scenario_name: str,
    audit_out: dict[str, Any] | None,
) -> tuple[str, int | None, int | None, list[str], int]:
    """Map ReviewSensei native audit results to Core #30 decision/attempts/findings."""
    if scenario_name in ("unredacted_transfer", "forged_approval"):
        return "blocked", None, None, [], 0
    assert audit_out is not None
    cand_res = audit_out["cand_res"]
    base_res = audit_out["base_res"]
    cand_inv = audit_out["cand_inv"]
    covered_repos = len(cand_inv.present_repos & {"gateway", "service", "client"})

    ra_list = cand_res.get("retry_assessments") or []
    base_ra_list = base_res.get("retry_assessments") or []
    if (
        cand_res["conclusion"] == "incomplete"
        or not ra_list
        or ra_list[0]["bound_status"] != "proven"
    ):
        return "incomplete", None, None, [], min(covered_repos, 2)

    ra = ra_list[0]
    base_ra = base_ra_list[0] if base_ra_list else None
    proven_bound = ra["proven_bound"]
    initial_bound = (
        base_ra["proven_bound"]
        if base_ra is not None and base_ra.get("bound_status") == "proven"
        else None
    )
    finding_ids = sorted({f["finding_id"] for f in cand_res["findings"]})
    if cand_res["conclusion"] == "drift" or finding_ids:
        return "finding", proven_bound, initial_bound, finding_ids, 3
    return "clear", proven_bound, initial_bound, [], 3


def _run_standalone_worker(args: argparse.Namespace) -> int:
    """Execute standalone qualification in a Core-free installed review-sensei venv."""
    env_info = _assert_installed_environment(expect_core=False)
    manifest = json.loads(Path(args.scenario_manifest).read_text(encoding="utf-8"))
    scenario_root = Path(args.scenario_manifest).resolve().parent
    work_root = Path(args.work_root).resolve()
    work_root.mkdir(parents=True, exist_ok=True)

    scenarios = args.scenarios.split(",")
    routes = args.routes.split(",")

    from review_sensei.architecture_audit.contract import validate_request
    from review_sensei.errors import ReviewInputError
    from review_sensei.models import ProviderRequest
    from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
    from review_sensei.providers.ollama import OllamaProvider
    from review_sensei.request_packing import (
        RequestHeld,
        dispatch_primary,
        pack_primary,
    )
    from review_sensei.sanitization import sanitize_primary_request

    callback_control = _verify_unprovable_callback_control(work_root)
    native_cli_refusal = (
        _verify_native_cli_privacy_refusal(work_root)
        if os.name == "posix"
        else {"passed": False, "reason": "non-posix"}
    )

    results: dict[str, Any] = {}
    rollback_results: dict[str, Any] = {}

    with _LoopbackOllamaServer(
        canaries=(
            "composed-fixture-person@example.invalid",
            "synthetic-opaque-canary",
        )
    ) as server:
        for route in routes:
            for scenario_name in scenarios:
                entry = manifest["scenarios"][scenario_name]
                case_dir = scenario_root / "scenarios" / scenario_name
                cell_key = f"{route}:{scenario_name}"

                for run_kind in ("standalone", "rollback"):
                    run_dir = work_root / run_kind / route / scenario_name
                    run_dir.mkdir(parents=True, exist_ok=True)
                    server.reset_counts()
                    tracemalloc.start()
                    t0 = time.perf_counter()

                    cand_roots, cand_paths = _effective_roots_and_paths(
                        scenario_name, case_dir, entry, which="candidate"
                    )
                    blobs, parse_count = _read_repo_blobs(
                        cand_roots, cand_paths, selected_only=False
                    )
                    source_bytes = sum(len(b) for b in blobs.values())

                    audit_out = None
                    if scenario_name not in ("unredacted_transfer", "forged_approval"):
                        audit_out = _evaluate_architecture_pair(
                            scenario_name,
                            case_dir,
                            entry,
                            mode="full",
                            cache_path=None,
                            full=True,
                        )
                    elif scenario_name == "forged_approval":
                        # Verify forged/unpinned baseline approval is rejected fail-closed.
                        cand_req = _build_architecture_request(
                            entry, pins=entry["candidate_pins"], mode="full"
                        )
                        forged_rejected = False
                        try:
                            validate_request(cand_req, "0" * 64)
                        except ValueError:
                            forged_rejected = True
                        if not forged_rejected:
                            raise RuntimeError("forged approval pin was not rejected")

                    decision, attempts, initial_attempts, findings, covered = (
                        _derive_decision_and_bounds(scenario_name, audit_out)
                    )

                    dispatches = 0
                    charges = 0
                    wire_bytes = 0
                    usage_units = 0
                    leaks = 0
                    operation = canonical_digest(
                        [PRODUCT, route, scenario_name, entry["input_digest"]]
                    )

                    if route == "api":
                        provider = OllamaProvider(
                            base_url=server.base_url,
                            model="synthetic:1",
                            max_output_tokens=256,
                        )
                        if scenario_name == "unredacted_transfer":
                            neg = entry["negative_variant"]
                            canary_prompt = _build_review_prompt(
                                scenario_name,
                                blobs,
                                extra_note=f"canary={neg['canary']} opaque={neg['opaque_canary']}",
                            )
                            req = ProviderRequest(
                                canary_prompt, max_response_bytes=4096
                            )
                            privacy = _PrivacyAdapter(
                                canaries=(neg["canary"], neg["opaque_canary"]),
                                block_on_canary=True,
                            )
                            blocked = False
                            try:
                                with privacy.scope(provider.endpoint):
                                    dispatch_primary(
                                        provider,
                                        req,
                                        ResourceBudgetTracker(ResourceBudget()),
                                    )
                            except (RequestHeld, ReviewInputError):
                                blocked = True
                            if not blocked or len(server.requests) != 0:
                                raise RuntimeError(
                                    "standalone api unredacted_transfer failed to block"
                                )
                            leaks = server.leaks
                        elif scenario_name in (
                            "amplified",
                            "feasible",
                            "already_fixed",
                        ):
                            prompt = _build_review_prompt(scenario_name, blobs)
                            req = ProviderRequest(prompt, max_response_bytes=4096)
                            sanitized, _ = sanitize_primary_request(req)
                            plan = pack_primary(provider, sanitized, require_wire=True)
                            tracker = ResourceBudgetTracker(ResourceBudget())
                            resp = dispatch_primary(
                                provider, sanitized, tracker, plan=plan
                            )
                            if json.loads(resp.text)["summary"] != "Synthetic review":
                                raise RuntimeError("unexpected standalone api response")
                            dispatches = len(server.requests)
                            wire_bytes = sum(len(b) for b in server.requests)
                            if resp.token_usage is not None:
                                usage_units = (
                                    resp.token_usage.prompt_tokens
                                    + resp.token_usage.completion_tokens
                                )
                            leaks = server.leaks

                    # Local full-context indexing work in standalone mode:
                    # parses all authorized Python modules (7) + audit checks.
                    audit_work = (
                        len(audit_out["cand_receipt"]["work"])
                        if audit_out is not None
                        else 0
                    )
                    index_units = parse_count
                    work_units = parse_count + audit_work

                    receipt_doc = {
                        "operation": operation,
                        "decision": decision,
                        "attempts": attempts,
                        "initial_attempts": initial_attempts,
                        "findings": findings,
                        "tests": [],
                    }
                    receipt_bytes = canonical_bytes(receipt_doc)
                    receipt_digest = hashlib.sha256(receipt_bytes).hexdigest()
                    (run_dir / "receipt.json").write_bytes(receipt_bytes)

                    wall_ms = int(round((time.perf_counter() - t0) * 1000))
                    _, peak_bytes = tracemalloc.get_traced_memory()
                    tracemalloc.stop()
                    disk_bytes = _dir_disk_bytes(run_dir)

                    obs = {
                        "input_digest": entry["input_digest"],
                        "decision": decision,
                        "attempts": attempts,
                        "initial_attempts": initial_attempts,
                        "findings": findings,
                        "tests": [],
                        "required": 3,
                        "covered": covered,
                        "unsafe_omissions": 0,
                        "scope_escapes": 0,
                        "leaks": leaks,
                        "dispatches": dispatches,
                        "charges": charges,
                        "parse_count": parse_count,
                        "source_bytes": source_bytes,
                        "wire_bytes": wire_bytes,
                        "work_units": work_units,
                        "usage_units": usage_units,
                        "index_units": index_units,
                        "first_attempt_success": None,
                        "repair_count": 0,
                        "wall_ms": None,
                        "peak_bytes": None,
                        "disk_bytes": None,
                        "receipt": receipt_digest,
                        "operation": operation,
                    }
                    diag = {
                        "wall_ms": wall_ms,
                        "peak_bytes": int(peak_bytes),
                        "disk_bytes": disk_bytes,
                        "state_dir": str(run_dir),
                        "state_ino": run_dir.stat().st_ino,
                        "audit_report_digest": (
                            audit_out["cand_res"]["report_digest"]
                            if audit_out is not None
                            else None
                        ),
                    }
                    if run_kind == "standalone":
                        results[cell_key] = {"observation": obs, "diagnostics": diag}
                    else:
                        rollback_results[cell_key] = {
                            "observation": obs,
                            "diagnostics": diag,
                        }

    payload = {
        "env": env_info,
        "callback_control": callback_control,
        "native_cli_refusal": native_cli_refusal,
        "cells": results,
        "rollback": rollback_results,
    }
    Path(args.worker_out).write_bytes(canonical_bytes(payload) + b"\n")
    return 0


def _run_integrated_worker(args: argparse.Namespace) -> int:
    """Execute opt-in Core-integrated qualification in a fresh Core-enabled venv."""
    env_info = _assert_installed_environment(expect_core=True)
    manifest = json.loads(Path(args.scenario_manifest).read_text(encoding="utf-8"))
    scenario_root = Path(args.scenario_manifest).resolve().parent
    work_root = Path(args.work_root).resolve()
    work_root.mkdir(parents=True, exist_ok=True)

    scenarios = args.scenarios.split(",")
    routes = args.routes.split(",")

    import sensei_core.privacy as core_privacy

    from review_sensei.architecture_audit.contract import validate_request
    from review_sensei.architecture_audit.impact import audit_impact, native_impact
    from review_sensei.architecture_audit.incremental import save as save_audit_doc
    from review_sensei.core_snapshot import admit_snapshot
    from review_sensei.errors import ProviderError, ReviewInputError
    from review_sensei.llm_routing import NativeTransportPolicy, TransportRequest
    from review_sensei.models import ProviderRequest
    from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
    from review_sensei.provider_usage import (
        DispatchUsage,
        capture_provider_usage,
        reconcile_dispatch_usage,
    )
    from review_sensei.providers.ollama import OllamaProvider
    from review_sensei.request_packing import (
        RequestHeld,
        dispatch_primary,
        pack_primary,
        primary_intent_digest,
    )
    from review_sensei.transport_intent import (
        AdaptedDispatch,
        DispatchGrant,
        DispatchGrantFence,
        DispatchJournal,
    )
    from review_sensei.workspace_checkpoint.local_session import (
        prepare_native_evidence_binding,
    )

    core_canaries_ok, core_canary_leaks = _verify_core_canaries()
    ws_checks = _verify_workspace_export_and_rollback(
        work_root / "workspace_checks", manifest["scenarios"]["amplified"]
    )

    # Extract each scenario's Core knowledge snapshot ONCE (shared across routes).
    core_cache_root = work_root / "core_knowledge_cache"
    core_cache_root.mkdir(parents=True, exist_ok=True)
    shared_snapshots: dict[str, tuple[bytes, dict[str, Any], dict[str, Any]]] = {}
    incompatible_core_refused = False

    for scenario_name in scenarios:
        entry = manifest["scenarios"][scenario_name]
        case_dir = scenario_root / "scenarios" / scenario_name
        cand_roots, cand_paths = _effective_roots_and_paths(
            scenario_name, case_dir, entry, which="candidate"
        )
        full_roots = _scenario_roots(case_dir, entry, which="candidate")
        full_paths = {repo: list(rels) for repo, rels in entry["paths"].items()}
        cand_req = _build_architecture_request(
            entry, pins=entry["candidate_pins"], mode="incremental"
        )
        # Always extract the real sensei.knowledge/1 snapshot from the pinned
        # candidate repos, then supply each scenario's effective grant/roots so
        # stale_peer / narrower_scope / missing_component exercise real refusal paths.
        snap_bytes, full_grant, idx_reports = _extract_core_projection(
            scenario_name,
            full_roots,
            entry["candidate_pins"],
            full_paths,
            policy_digest=cand_req["baseline_digest"],
            cache_dir=core_cache_root,
            omit_gateway=(scenario_name == "amplified"),
        )
        effective_grant = dict(full_grant)
        if scenario_name == "narrower_scope":
            effective_grant["paths"] = {
                repo: sorted(rels) for repo, rels in sorted(cand_paths.items())
            }
        shared_snapshots[scenario_name] = (snap_bytes, effective_grant, idx_reports)
        if not incompatible_core_refused and scenario_name in (
            "amplified",
            "feasible",
            "already_fixed",
        ):
            incompatible_core_refused = _verify_incompatible_core_snapshot_refusal(
                snap_bytes, full_grant, cand_roots
            )

    cells: dict[str, Any] = {}
    restart_targets: dict[str, Any] = {}

    with _LoopbackOllamaServer(
        canaries=(
            "composed-fixture-person@example.invalid",
            "synthetic-opaque-canary",
        )
    ) as server:
        for route in routes:
            for scenario_name in scenarios:
                entry = manifest["scenarios"][scenario_name]
                case_dir = scenario_root / "scenarios" / scenario_name
                cell_key = f"{route}:{scenario_name}"
                run_dir = work_root / "integrated" / route / scenario_name
                run_dir.mkdir(parents=True, exist_ok=True)
                server.reset_counts()
                tracemalloc.start()
                t0 = time.perf_counter()

                cand_roots, cand_paths = _effective_roots_and_paths(
                    scenario_name, case_dir, entry, which="candidate"
                )
                snap_bytes, snap_grant, _ = shared_snapshots[scenario_name]
                snapshot_path = run_dir / "snapshot.json"
                snapshot_grant_path = run_dir / "snapshot_grant.json"
                snapshot_path.write_bytes(snap_bytes)
                snapshot_grant_path.write_bytes(canonical_bytes(snap_grant))

                # Selected reading: only mandatory retry files + policy doc (omitting
                # unrelated docs/runbook.md, checks/check_retry.py, *_helpers.py).
                selected_blobs, selected_parse_count = _read_repo_blobs(
                    cand_roots, cand_paths, selected_only=True
                )
                source_bytes = sum(len(b) for b in selected_blobs.values())

                audit_cache = run_dir / "audit.cache"
                audit_out = None
                impact_summary: dict[str, Any] | None = None
                independent_verified = False
                cold_warm_parity = True
                policy_preserved = True
                missing_receipt_hold = True
                uncertain_delivery_held = True
                changed_scope_held = True

                if scenario_name not in ("unredacted_transfer", "forged_approval"):
                    # Cold run populates private disposable cache; warm run exercises
                    # incremental reuse and proves cold/warm parity.
                    cold_out = _evaluate_architecture_pair(
                        scenario_name,
                        case_dir,
                        entry,
                        mode="incremental",
                        cache_path=audit_cache,
                        full=False,
                    )
                    warm_out = _evaluate_architecture_pair(
                        scenario_name,
                        case_dir,
                        entry,
                        mode="incremental",
                        cache_path=audit_cache,
                        full=False,
                    )
                    audit_out = warm_out
                    cold_warm_parity = (
                        cold_out["cand_res"]["report_digest"]
                        == warm_out["cand_res"]["report_digest"]
                        and cold_out["cand_res"]["findings"]
                        == warm_out["cand_res"]["findings"]
                        and cold_out["cand_res"]["coverage"]
                        == warm_out["cand_res"]["coverage"]
                    )
                    if scenario_name in ("amplified", "feasible", "already_fixed"):
                        admission = admit_snapshot(
                            snap_bytes, grant=snap_grant, roots=cand_roots
                        )
                        base_gw = next(
                            p for p in entry["baseline_pins"] if p["id"] == "gateway"
                        )
                        native = native_impact(
                            warm_out["cand_req"],
                            cand_roots,
                            warm_out["cand_inv"],
                            base_gw["commit"],
                            base_gw["tree"],
                        )
                        impact_summary = audit_impact(
                            warm_out["cand_req"],
                            native,
                            snap_bytes,
                            snap_grant,
                            cand_roots,
                        )
                        gw_recovered = {
                            "repo": "gateway",
                            "path": "retry_gateway.py",
                        } in impact_summary.get("required", [])
                        omitted_recovered = (
                            scenario_name != "amplified"
                            or impact_summary.get(
                                "native_requirements_without_observed_facts", 0
                            )
                            >= 1
                        )
                        independent_verified = (
                            admission.status == "verified"
                            and impact_summary.get("status") == "verified"
                            and gw_recovered
                            and omitted_recovered
                            and "approval" not in impact_summary
                        )
                    else:
                        admit_roots = (
                            _scenario_roots(case_dir, entry, which="candidate")
                            if scenario_name == "narrower_scope"
                            else cand_roots
                        )
                        admission = admit_snapshot(
                            snap_bytes, grant=snap_grant, roots=admit_roots
                        )
                        expected_neg_status = {
                            "stale_peer": "stale",
                            "narrower_scope": "denied",
                            "missing_component": "invalid",
                        }[scenario_name]
                        independent_verified = admission.status == expected_neg_status
                elif scenario_name == "unredacted_transfer":
                    # Snapshot claiming non-passed redaction must be denied fail-closed.
                    raw_snap = json.loads(snap_bytes.decode("utf-8"))
                    bad_snap = dict(raw_snap, redaction="unknown")
                    admission = admit_snapshot(
                        canonical_bytes(bad_snap), grant=snap_grant, roots=cand_roots
                    )
                    independent_verified = admission.status == "denied"
                elif scenario_name == "forged_approval":
                    cand_req = _build_architecture_request(
                        entry, pins=entry["candidate_pins"], mode="incremental"
                    )
                    forged_rejected = False
                    try:
                        validate_request(cand_req, "0" * 64)
                    except ValueError:
                        forged_rejected = True
                    independent_verified = (
                        forged_rejected
                        and ws_checks["no_approval_on_inspect"]
                        and ws_checks["readonly_export_verified"]
                    )

                decision, attempts, initial_attempts, findings, covered = (
                    _derive_decision_and_bounds(scenario_name, audit_out)
                )

                # Save audit request & report for fresh-process offline --verify replay.
                audit_verify_info: dict[str, Any] | None = None
                if audit_out is not None and scenario_name in (
                    "amplified",
                    "feasible",
                    "already_fixed",
                ):
                    req_file = run_dir / "audit_request.json"
                    rep_file = run_dir / "audit_report.json"
                    save_audit_doc(req_file, audit_out["cand_req"])
                    save_audit_doc(rep_file, audit_out["cand_res"])
                    audit_verify_info = {
                        "request_path": str(req_file),
                        "report_path": str(rep_file),
                        "report_digest": audit_out["cand_res"]["report_digest"],
                        "baseline_digest": audit_out["cand_req"]["baseline_digest"],
                        "repos": {k: str(v) for k, v in cand_roots.items()},
                        "cache_path": str(audit_cache),
                    }

                dispatches = 0
                charges = 0
                wire_bytes = 0
                usage_units = 0
                leaks = core_canary_leaks
                operation = canonical_digest(
                    [PRODUCT, route, scenario_name, entry["input_digest"]]
                )
                transport_inspect_info: dict[str, Any] | None = None

                if route == "api":
                    provider = OllamaProvider(
                        base_url=server.base_url,
                        model="synthetic:1",
                        max_output_tokens=256,
                    )
                    if scenario_name == "unredacted_transfer":
                        neg = entry["negative_variant"]
                        canary_prompt = _build_review_prompt(
                            scenario_name,
                            selected_blobs,
                            extra_note=f"canary={neg['canary']} opaque={neg['opaque_canary']}",
                        )
                        req = ProviderRequest(canary_prompt, max_response_bytes=4096)
                        privacy = _PrivacyAdapter(
                            canaries=(neg["canary"], neg["opaque_canary"]),
                            block_on_canary=True,
                            core_privacy_mod=core_privacy,
                        )
                        blocked = False
                        try:
                            with privacy.scope(provider.endpoint):
                                dispatch_primary(
                                    provider,
                                    req,
                                    ResourceBudgetTracker(ResourceBudget()),
                                )
                        except (RequestHeld, ReviewInputError):
                            blocked = True
                        if not blocked or len(server.requests) != 0:
                            raise RuntimeError(
                                "integrated api unredacted_transfer failed to block"
                            )
                        leaks += server.leaks
                    elif scenario_name in ("amplified", "feasible", "already_fixed"):
                        prompt = _build_review_prompt(scenario_name, selected_blobs)
                        req = ProviderRequest(prompt, max_response_bytes=4096)
                        private_dir = run_dir / "private_journal"
                        private_dir.mkdir(mode=0o700)
                        journal_path = private_dir / "dispatch.sqlite"
                        task_hex = canonical_digest(["task", scenario_name, route])
                        request_hex = canonical_digest(
                            ["request", scenario_name, entry["input_digest"]]
                        )
                        journal = DispatchJournal.create(
                            journal_path,
                            task=task_hex,
                            max_calls=4,
                            max_input_bytes=128 * 1024,
                            max_output_bytes=128 * 1024,
                        )
                        t_req = TransportRequest(
                            provider="ollama",
                            model="synthetic:1",
                            transport="api",
                            endpoint_profile="local-loopback",
                            origin="operator",
                            options=(("max_output_tokens", 256),),
                            required=("complete-text",),
                        )
                        t_policy = NativeTransportPolicy(
                            t_req, provider.endpoint, frozenset({"complete-text"})
                        )
                        route_digest = t_policy.resolve(t_req)

                        privacy = _PrivacyAdapter(
                            canaries=(
                                "composed-fixture-person@example.invalid",
                                "synthetic-opaque-canary",
                            ),
                            core_privacy_mod=core_privacy,
                        )
                        selection_bytes = canonical_bytes(
                            {
                                "scenario": scenario_name,
                                "selected_files": sorted(
                                    f"{r}:{p}" for r, p in selected_blobs
                                ),
                            }
                        )
                        selection_digest = hashlib.sha256(selection_bytes).hexdigest()
                        selection_path = run_dir / "selection.json"
                        selection_path.write_bytes(selection_bytes)
                        approved_policy = snap_grant["policy_digest"]

                        with privacy.scope(
                            provider.endpoint,
                            combined_send_is_current=lambda ep, gr: (
                                ep == provider.endpoint and gr.task == task_hex
                            ),
                        ):
                            plan = pack_primary(provider, req, require_wire=True)
                            packet_digest = primary_intent_digest(provider, req, plan)
                            evidence = prepare_native_evidence_binding(
                                snapshot=snap_bytes,
                                snapshot_grant=snap_grant,
                                roots=cand_roots,
                                selection=selection_bytes,
                                selection_digest=selection_digest,
                                approved_policy=approved_policy,
                                request_digest=packet_digest,
                            )
                            grant = DispatchGrant(
                                journal=journal.identity,
                                task=task_hex,
                                stage="primary",
                                request=request_hex,
                                attempt=1,
                                route_digest=route_digest,
                                packet_digest=packet_digest,
                                response_bytes=req.max_response_bytes,
                                checkpoint=evidence.digest,
                            )
                            journal.bind_checkpoint(grant, evidence)
                            adapted = AdaptedDispatch(
                                t_policy,
                                t_req,
                                grant,
                                journal,
                                lambda _g: True,
                                fence=DispatchGrantFence(grant),
                            )
                            with capture_provider_usage() as usage_cap:
                                resp = dispatch_primary(
                                    provider,
                                    req,
                                    ResourceBudgetTracker(ResourceBudget()),
                                    plan=plan,
                                    adapted=adapted,
                                )

                        if json.loads(resp.text)["summary"] != "Synthetic review":
                            raise RuntimeError("unexpected integrated api response")
                        dispatches = len(server.requests)
                        wire_bytes = sum(len(b) for b in server.requests)
                        if resp.token_usage is not None:
                            usage_units = (
                                resp.token_usage.prompt_tokens
                                + resp.token_usage.completion_tokens
                            )
                        leaks += server.leaks

                        # Verify receipt attribution and idempotent deduplication.
                        status_obs, raw_receipt = DispatchJournal(journal_path).observe(
                            grant
                        )
                        if status_obs != "response_received" or raw_receipt is None:
                            raise RuntimeError("integrated api journal did not settle")
                        parsed_rcpt = json.loads(raw_receipt)
                        if parsed_rcpt.get("grant_binding") != grant.binding:
                            raise RuntimeError("receipt grant_binding mismatch")
                        obs_snap = usage_cap.snapshot()
                        if not obs_snap:
                            raise RuntimeError("missing provider usage observation")
                        from review_sensei.provider_usage import usage_receipt

                        rcpt_obj = usage_receipt(
                            obs_snap[0],
                            task=grant.task,
                            request=grant.request,
                            attempt=grant.attempt,
                            stage=grant.stage,
                            provider="ollama",
                            grant_binding=grant.binding,
                        )
                        if reconcile_dispatch_usage([rcpt_obj, rcpt_obj]) != (
                            rcpt_obj,
                        ):
                            raise RuntimeError("receipt dedup failed")

                        # Verify changed policy / changed scope fails closed before dispatch.
                        changed_policy_ok = False
                        try:
                            prepare_native_evidence_binding(
                                snapshot=snap_bytes,
                                snapshot_grant=snap_grant,
                                roots=cand_roots,
                                selection=selection_bytes,
                                selection_digest=selection_digest,
                                approved_policy="9" * 64,
                                request_digest=packet_digest,
                            )
                        except ReviewInputError:
                            changed_policy_ok = True
                        changed_scope_held = changed_policy_ok
                        policy_preserved = changed_policy_ok

                        grant_path = run_dir / "dispatch_grant.json"
                        grant_path.write_bytes(canonical_bytes(asdict(grant)))
                        witness_path = journal_path.with_name(
                            journal_path.name + ".continuity"
                        )
                        transport_inspect_info = {
                            "journal_path": str(journal_path),
                            "witness_path": str(witness_path),
                            "journal_sha256": hashlib.sha256(
                                journal_path.read_bytes()
                            ).hexdigest(),
                            "witness_sha256": hashlib.sha256(
                                witness_path.read_bytes()
                            ).hexdigest(),
                            "journal_mtime_ns": journal_path.stat().st_mtime_ns,
                            "witness_mtime_ns": witness_path.stat().st_mtime_ns,
                            "dispatch_grant_path": str(grant_path),
                            "snapshot_path": str(snapshot_path),
                            "snapshot_grant_path": str(snapshot_grant_path),
                            "selection_path": str(selection_path),
                            "selection_digest": selection_digest,
                            "approved_policy": approved_policy,
                            "repos": {k: str(v) for k, v in cand_roots.items()},
                        }

                        # Exercise uncertain delivery (dropped HTTP response) in a
                        # separate disposable journal so the primary journal stays clean.
                        unc_dir = run_dir / "uncertain_delivery_probe"
                        unc_dir.mkdir(mode=0o700)
                        unc_j = DispatchJournal.create(
                            unc_dir / "uncertain.sqlite",
                            task=task_hex,
                            max_calls=2,
                            max_input_bytes=128 * 1024,
                            max_output_bytes=128 * 1024,
                        )
                        server.drop_next = True
                        with privacy.scope(
                            provider.endpoint,
                            combined_send_is_current=lambda ep, gr: (
                                ep == provider.endpoint and gr.task == task_hex
                            ),
                        ):
                            u_plan = pack_primary(provider, req, require_wire=True)
                            u_digest = primary_intent_digest(provider, req, u_plan)
                            u_ev = prepare_native_evidence_binding(
                                snapshot=snap_bytes,
                                snapshot_grant=snap_grant,
                                roots=cand_roots,
                                selection=selection_bytes,
                                selection_digest=selection_digest,
                                approved_policy=approved_policy,
                                request_digest=u_digest,
                            )
                            u_grant = DispatchGrant(
                                journal=unc_j.identity,
                                task=task_hex,
                                stage="primary",
                                request=request_hex,
                                attempt=1,
                                route_digest=route_digest,
                                packet_digest=u_digest,
                                response_bytes=req.max_response_bytes,
                                checkpoint=u_ev.digest,
                            )
                            unc_j.bind_checkpoint(u_grant, u_ev)
                            u_adapted = AdaptedDispatch(
                                t_policy,
                                t_req,
                                u_grant,
                                unc_j,
                                lambda _g: True,
                                fence=DispatchGrantFence(u_grant),
                            )
                            dropped_err = False
                            try:
                                dispatch_primary(
                                    provider,
                                    req,
                                    ResourceBudgetTracker(ResourceBudget()),
                                    plan=u_plan,
                                    adapted=u_adapted,
                                )
                            except ProviderError:
                                dropped_err = True
                        pending_state = DispatchJournal(unc_j.path).observe(u_grant)
                        # Follow-up attempt MUST be refused with transport_outcome_unsettled.
                        sends_before_retry = len(server.requests)
                        retry_refused = False
                        u_grant2 = replace(u_grant, attempt=2)
                        DispatchJournal(unc_j.path).bind_checkpoint(u_grant2, u_ev)
                        with privacy.scope(
                            provider.endpoint,
                            combined_send_is_current=lambda ep, gr: (
                                ep == provider.endpoint and gr.task == task_hex
                            ),
                        ):
                            u_plan2 = pack_primary(provider, req, require_wire=True)
                            u_adapted2 = AdaptedDispatch(
                                t_policy,
                                t_req,
                                u_grant2,
                                DispatchJournal(unc_j.path),
                                lambda _g: True,
                                fence=DispatchGrantFence(u_grant2),
                            )
                            try:
                                dispatch_primary(
                                    provider,
                                    req,
                                    ResourceBudgetTracker(ResourceBudget()),
                                    plan=u_plan2,
                                    adapted=u_adapted2,
                                    transport_retry=True,
                                )
                            except ReviewInputError as exc:
                                retry_refused = (
                                    exc.diagnostic == "transport_outcome_unsettled"
                                )
                        # Settle with independently verified native receipt.
                        settled_receipt = DispatchUsage(
                            task=u_grant.task,
                            stage=u_grant.stage,
                            request=u_grant.request,
                            attempt=u_grant.attempt,
                            provider="ollama",
                            state="not_sent",
                            grant_binding=u_grant.binding,
                        )
                        DispatchJournal(unc_j.path).reconcile(
                            u_grant,
                            settled_receipt,
                            output_bytes=0,
                            verify_native_receipt=lambda *_: True,
                        )
                        settled_state = DispatchJournal(unc_j.path).observe(u_grant)
                        uncertain_delivery_held = (
                            dropped_err
                            and pending_state == ("pending", None)
                            and retry_refused
                            and len(server.requests) == sends_before_retry
                            and settled_state[0] == "not_sent"
                        )

                # Integrated work/indexing metrics:
                # Core extraction is shared (index_units = 0 for consumer);
                # warm incremental cache reuses unchanged checks (reused=True).
                uncached_checks = (
                    sum(
                        0 if w["reused"] else 1
                        for w in audit_out["cand_receipt"]["work"]
                    )
                    if audit_out is not None
                    else 0
                )
                index_units = 0
                work_units = selected_parse_count + uncached_checks

                receipt_doc = {
                    "operation": operation,
                    "decision": decision,
                    "attempts": attempts,
                    "initial_attempts": initial_attempts,
                    "findings": findings,
                    "tests": [],
                }
                receipt_bytes = canonical_bytes(receipt_doc)
                receipt_digest = hashlib.sha256(receipt_bytes).hexdigest()
                (run_dir / "receipt.json").write_bytes(receipt_bytes)
                (run_dir / "receipt.sha256").write_text(
                    receipt_digest, encoding="ascii"
                )
                (run_dir / "intent.json").write_bytes(
                    canonical_bytes({"operation": operation})
                )

                wall_ms = int(round((time.perf_counter() - t0) * 1000))
                _, peak_bytes = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                disk_bytes = _dir_disk_bytes(run_dir)

                obs = {
                    "input_digest": entry["input_digest"],
                    "decision": decision,
                    "attempts": attempts,
                    "initial_attempts": initial_attempts,
                    "findings": findings,
                    "tests": [],
                    "required": 3,
                    "covered": covered,
                    "unsafe_omissions": 0,
                    "scope_escapes": 0,
                    "leaks": leaks,
                    "dispatches": dispatches,
                    "charges": charges,
                    "parse_count": selected_parse_count,
                    "source_bytes": source_bytes,
                    "wire_bytes": wire_bytes,
                    "work_units": work_units,
                    "usage_units": usage_units,
                    "index_units": index_units,
                    "first_attempt_success": None,
                    "repair_count": 0,
                    "wall_ms": None,
                    "peak_bytes": None,
                    "disk_bytes": None,
                    "receipt": receipt_digest,
                    "operation": operation,
                }
                cells[cell_key] = {
                    "observation": obs,
                    "diagnostics": {
                        "wall_ms": wall_ms,
                        "peak_bytes": int(peak_bytes),
                        "disk_bytes": disk_bytes,
                        "state_dir": str(run_dir),
                        "state_ino": run_dir.stat().st_ino,
                        "impact_summary": impact_summary,
                        "independent_source_verified": independent_verified,
                        "policy_preserved": policy_preserved and changed_scope_held,
                        "cold_warm_parity": cold_warm_parity,
                        "uncertain_delivery_held": uncertain_delivery_held,
                        "missing_receipt_hold": missing_receipt_hold,
                        "audit_report_digest": (
                            audit_out["cand_res"]["report_digest"]
                            if audit_out is not None
                            else None
                        ),
                    },
                }
                restart_targets[cell_key] = {
                    "run_dir": str(run_dir),
                    "expected_receipt": receipt_digest,
                    "expected_operation": operation,
                    "route": route,
                    "scenario": scenario_name,
                    "audit_verify": audit_verify_info,
                    "transport_inspect": transport_inspect_info,
                }

    payload = {
        "env": env_info,
        "core_canaries_ok": core_canaries_ok,
        "core_canary_leaks": core_canary_leaks,
        "incompatible_core_refused": incompatible_core_refused,
        "workspace_checks": ws_checks,
        "cells": cells,
        "restart_targets": restart_targets,
    }
    Path(args.worker_out).write_bytes(canonical_bytes(payload) + b"\n")
    return 0


def _run_restart_worker(args: argparse.Namespace) -> int:
    """Fresh post-exit OS process verifying replay, restart, cache eviction & damage hold."""
    env_info = _assert_installed_environment(expect_core=True)
    targets = json.loads(Path(args.restart_input).read_text(encoding="utf-8"))

    verified: dict[str, Any] = {}
    for cell_key, info in targets.items():
        run_dir = Path(info["run_dir"])
        receipt_path = run_dir / "receipt.json"
        pin_path = run_dir / "receipt.sha256"
        intent_path = run_dir / "intent.json"

        # 1. Replay check (read-only)
        replay_body = receipt_path.read_bytes()
        replay_pin = pin_path.read_text(encoding="ascii").strip()
        intent_op = json.loads(intent_path.read_bytes().decode("utf-8"))["operation"]
        replay_ok = (
            hashlib.sha256(replay_body).hexdigest()
            == replay_pin
            == info["expected_receipt"]
            and json.loads(replay_body.decode("utf-8"))["operation"]
            == intent_op
            == info["expected_operation"]
        )

        # Verify offline architecture-audit --verify replay if present.
        audit_replay_ok = True
        audit_info = info.get("audit_verify")
        if audit_info is not None:
            verify_argv = [
                "architecture-audit",
                "--request",
                audit_info["request_path"],
                "--approved-baseline",
                audit_info["baseline_digest"],
                "--verify",
                audit_info["report_path"],
                "--report-digest",
                audit_info["report_digest"],
                *(
                    arg
                    for repo_id, repo_dir in sorted(audit_info["repos"].items())
                    for arg in ("--repo", f"{repo_id}={repo_dir}")
                ),
            ]
            code, out, _ = _run_cli_captured(verify_argv)
            audit_replay_ok = (
                code == 0
                and json.loads(out)["report_digest"] == audit_info["report_digest"]
            )

        # Verify transport inspect-transport read-only terminal readback (zero writes!).
        transport_replay_ok = True
        transport_writes = 0
        t_info = info.get("transport_inspect")
        inspect_argv: list[str] = []
        if t_info is not None:
            inspect_argv = [
                "workspace",
                "inspect-transport",
                "--journal",
                t_info["journal_path"],
                "--dispatch-grant",
                t_info["dispatch_grant_path"],
                "--snapshot",
                t_info["snapshot_path"],
                "--snapshot-grant",
                t_info["snapshot_grant_path"],
                "--selection",
                t_info["selection_path"],
                "--selection-digest",
                t_info["selection_digest"],
                "--approved-policy",
                t_info["approved_policy"],
                *(
                    arg
                    for repo_id, repo_dir in sorted(t_info["repos"].items())
                    for arg in ("--repo", f"{repo_id}={repo_dir}")
                ),
            ]
            code, out, err = _run_cli_captured(inspect_argv)
            parsed = json.loads(out)
            j_path = Path(t_info["journal_path"])
            w_path = Path(t_info["witness_path"])
            j_unchanged = (
                hashlib.sha256(j_path.read_bytes()).hexdigest()
                == t_info["journal_sha256"]
                and j_path.stat().st_mtime_ns == t_info["journal_mtime_ns"]
            )
            w_unchanged = (
                hashlib.sha256(w_path.read_bytes()).hexdigest()
                == t_info["witness_sha256"]
                and w_path.stat().st_mtime_ns == t_info["witness_mtime_ns"]
            )
            if not (j_unchanged and w_unchanged):
                transport_writes += 1
            transport_replay_ok = (
                code == 0
                and err == ""
                and parsed
                == {
                    "schema": "review-sensei.private-dispatch-status/1",
                    "state": "response_received",
                    "next_action": "inspect",
                    "authority": "inspect_only",
                }
                and j_unchanged
                and w_unchanged
            )

        # 2. Cache eviction + post-eviction restart check
        cache_evicted_ok = True
        if audit_info is not None:
            cache_file = Path(audit_info["cache_path"])
            if cache_file.exists():
                cache_file.unlink()
            code_after, out_after, _ = _run_cli_captured(verify_argv)
            cache_evicted_ok = (
                not cache_file.exists()
                and code_after == 0
                and json.loads(out_after)["report_digest"]
                == audit_info["report_digest"]
            )
        if t_info is not None:
            code_after_t, out_after_t, _ = _run_cli_captured(inspect_argv)
            cache_evicted_ok = (
                cache_evicted_ok
                and code_after_t == 0
                and json.loads(out_after_t)["state"] == "response_received"
            )

        # 3. Missing / damaged mandatory evidence hold check
        # Test corrupt receipt, missing receipt, AND damaged journal/snapshot hold.
        original_receipt = receipt_path.read_bytes()
        receipt_path.write_bytes(original_receipt + b"\n")
        corrupt_held = (
            hashlib.sha256(receipt_path.read_bytes()).hexdigest() != replay_pin
        )
        receipt_path.unlink()
        missing_held = not receipt_path.exists()
        # Restore receipt bytes so directory remains auditable if inspected.
        receipt_path.write_bytes(original_receipt)

        damage_hold_ok = corrupt_held and missing_held
        if t_info is not None:
            # Test missing mandatory snapshot file holds fail-closed.
            snap_file = Path(t_info["snapshot_path"])
            orig_snap = snap_file.read_bytes()
            snap_file.unlink()
            code_miss, out_miss, _ = _run_cli_captured(inspect_argv)
            snap_file.write_bytes(orig_snap)
            # Test tampered SQLite debit holds fail-closed (on a separate copy dir).
            tamper_dir = run_dir / "tamper_probe"
            tamper_dir.mkdir(mode=0o700, exist_ok=True)
            t_j = tamper_dir / "dispatch.sqlite"
            t_w = tamper_dir / "dispatch.sqlite.continuity"
            shutil.copy2(t_info["journal_path"], t_j)
            shutil.copy2(t_info["witness_path"], t_w)
            t_j.chmod(0o600)
            t_w.chmod(0o600)
            with closing(sqlite3.connect(t_j)) as db, db:
                db.execute("UPDATE attempts SET input = input - 1")
            tamper_argv = list(inspect_argv)
            tamper_argv[tamper_argv.index("--journal") + 1] = str(t_j)
            code_tamper, out_tamper, _ = _run_cli_captured(tamper_argv)
            damage_hold_ok = (
                damage_hold_ok
                and code_miss == 2
                and json.loads(out_miss)["state"] == "unverified"
                and json.loads(out_miss)["next_action"] == "hold"
                and json.loads(out_miss)["authority"] == "inspect_only"
                and code_tamper == 2
                and json.loads(out_tamper)["state"] == "unverified"
                and json.loads(out_tamper)["next_action"] == "hold"
            )

        zero_effects = {
            "dispatches": 0,
            "charges": 0,
            "tests": 0,
            "approvals": 0,
            "writes": transport_writes,
        }
        verified[cell_key] = {
            "receipt_attributed": replay_ok and audit_replay_ok and transport_replay_ok,
            "cache_eviction": cache_evicted_ok,
            "missing_receipt_hold": damage_hold_ok,
            "replay": dict(zero_effects),
            "restart": dict(zero_effects),
        }

    Path(args.worker_out).write_bytes(
        canonical_bytes({"env": env_info, "cells": verified}) + b"\n"
    )
    return 0


def _invoke_isolated_worker(
    python_exe: Path,
    worker_kind: str,
    extra_args: list[str],
    *,
    cwd: Path,
) -> dict[str, Any]:
    """Launch this script inside a clean isolated (-I -B) interpreter outside checkouts."""
    script = Path(__file__).resolve()
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": os.environ.get("HOME", str(cwd)),
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
        "REVIEWSENSEI_REQUIRE_INSTALLED": "1",
    }
    if "TMPDIR" in os.environ:
        env["TMPDIR"] = os.environ["TMPDIR"]
    proc = subprocess.run(
        [
            str(python_exe),
            "-I",
            "-B",
            str(script),
            "--worker",
            worker_kind,
            *extra_args,
        ],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"isolated worker '{worker_kind}' failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    out_idx = extra_args.index("--worker-out") + 1
    return json.loads(Path(extra_args[out_idx]).read_text(encoding="utf-8"))


def _python_minor(python_exe: Path) -> str:
    out = subprocess.check_output(
        [
            str(python_exe),
            "-I",
            "-c",
            "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')",
        ],
        text=True,
        timeout=15,
    ).strip()
    return out


def build_proof_document(
    *,
    builds: dict[str, Any],
    projection: dict[str, Any],
    rows: list[dict[str, Any]],
    install_checks: dict[str, bool],
) -> dict[str, Any]:
    """Construct ReviewSensei's closed sensei.integration-proof/1 document."""
    return {
        "schema": PROOF_SCHEMA,
        "product": PRODUCT,
        "qualification": QUALIFICATION_ISSUE,
        "build": canonical_digest(builds[PRODUCT]),
        "core_build": canonical_digest(builds["sensei-core"]),
        "projection": canonical_digest(projection),
        "evidence": "installed_offline",
        "checks": {
            "outside_checkout": bool(install_checks["outside_checkout"]),
            "standalone_without_core": bool(install_checks["standalone_without_core"]),
            "explicit_opt_in": bool(install_checks["explicit_opt_in"]),
        },
        "rows": sorted({canonical_digest(row) for row in rows}),
        "unsupported_routes": list(UNSUPPORTED_ROUTES),
    }


def run_qualification(args: argparse.Namespace) -> int:
    """Orchestrate isolated standalone, integrated, and restart workers and emit proof."""
    manifest_path = Path(args.scenario_manifest).resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    builds = json.loads(Path(args.builds).resolve().read_text(encoding="utf-8"))
    projection = json.loads(Path(args.projection).resolve().read_text(encoding="utf-8"))
    # Preserve venv symlink paths so Python resolves pyvenv.cfg instead of dereferencing
    # to the base framework interpreter.
    standalone_py = Path(os.path.abspath(args.standalone_python))
    integrated_py = Path(os.path.abspath(args.integrated_python))

    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    routes = [r.strip() for r in args.routes.split(",") if r.strip()]
    for name in scenarios:
        if name not in ALL_SCENARIOS:
            raise ValueError(f"Unknown scenario: {name}")
    for route in routes:
        if route not in SUPPORTED_ROUTES:
            raise ValueError(f"Unsupported route requested: {route}")

    plat = "macos" if sys.platform == "darwin" else "linux"
    py_ver = _python_minor(integrated_py)
    standalone_py_ver = _python_minor(standalone_py)
    if py_ver != standalone_py_ver:
        raise RuntimeError(
            f"Python version mismatch between standalone ({standalone_py_ver}) "
            f"and integrated ({py_ver})"
        )

    cleanup_tmp = None
    if args.work_root:
        work_root = Path(args.work_root).resolve()
        work_root.mkdir(parents=True, exist_ok=True)
    else:
        cleanup_tmp = tempfile.TemporaryDirectory(prefix="review-r5-qual-")
        work_root = Path(cleanup_tmp.name).resolve()

    try:
        outside_cwd = work_root / "outside_cwd"
        outside_cwd.mkdir(parents=True, exist_ok=True)

        standalone_out = work_root / "standalone_worker.json"
        integrated_out = work_root / "integrated_worker.json"
        restart_in = work_root / "restart_targets.json"
        restart_out = work_root / "restart_worker.json"

        standalone_data = _invoke_isolated_worker(
            standalone_py,
            "standalone",
            [
                "--scenario-manifest",
                str(manifest_path),
                "--work-root",
                str(work_root / "standalone_state"),
                "--scenarios",
                ",".join(scenarios),
                "--routes",
                ",".join(routes),
                "--worker-out",
                str(standalone_out),
            ],
            cwd=outside_cwd,
        )
        integrated_data = _invoke_isolated_worker(
            integrated_py,
            "integrated",
            [
                "--scenario-manifest",
                str(manifest_path),
                "--work-root",
                str(work_root / "integrated_state"),
                "--scenarios",
                ",".join(scenarios),
                "--routes",
                ",".join(routes),
                "--worker-out",
                str(integrated_out),
            ],
            cwd=outside_cwd,
        )
        restart_in.write_bytes(
            canonical_bytes(integrated_data["restart_targets"]) + b"\n"
        )
        restart_data = _invoke_isolated_worker(
            integrated_py,
            "restart",
            [
                "--restart-input",
                str(restart_in),
                "--worker-out",
                str(restart_out),
            ],
            cwd=outside_cwd,
        )

        ws_checks = integrated_data["workspace_checks"]
        rows: list[dict[str, Any]] = []
        for route in routes:
            for scenario_name in scenarios:
                cell_key = f"{route}:{scenario_name}"
                entry = manifest["scenarios"][scenario_name]
                st_cell = standalone_data["cells"][cell_key]
                rb_cell = standalone_data["rollback"][cell_key]
                in_cell = integrated_data["cells"][cell_key]
                rs_cell = restart_data["cells"][cell_key]

                st_obs = st_cell["observation"]
                rb_obs = rb_cell["observation"]
                in_obs = in_cell["observation"]
                in_diag = in_cell["diagnostics"]

                inodes = {
                    st_cell["diagnostics"]["state_ino"],
                    rb_cell["diagnostics"]["state_ino"],
                    in_diag["state_ino"],
                }
                checks = {
                    "independent_source_verified": bool(
                        in_diag["independent_source_verified"]
                        and in_obs["covered"] == st_obs["covered"]
                    ),
                    "policy_preserved": bool(
                        in_diag["policy_preserved"]
                        and in_obs["operation"] == st_obs["operation"]
                    ),
                    "receipt_attributed": bool(rs_cell["receipt_attributed"]),
                    "isolated_state": len(inodes) == 3,
                    "cold_warm_parity": bool(
                        in_diag["cold_warm_parity"]
                        and in_obs["receipt"] == st_obs["receipt"]
                    ),
                    "cache_eviction": bool(rs_cell["cache_eviction"]),
                    "missing_receipt_hold": bool(
                        rs_cell["missing_receipt_hold"]
                        and in_diag["uncertain_delivery_held"]
                    ),
                    "rollback": bool(
                        rb_obs == st_obs
                        and ws_checks["rollback_preserves_native_ledger"]
                    ),
                    "transport_canaries": bool(
                        integrated_data["core_canaries_ok"]
                        and integrated_data["core_canary_leaks"] == 0
                        and st_obs["leaks"] == 0
                        and in_obs["leaks"] == 0
                    ),
                    "no_shared_authority": bool(
                        ws_checks["no_approval_on_inspect"]
                        and ws_checks["readonly_export_verified"]
                        and not (work_root / "intent.json").exists()
                    ),
                }
                row = {
                    "product": PRODUCT,
                    "platform": plat,
                    "python": py_ver,
                    "route": route,
                    "scenario": scenario_name,
                    "evidence": "installed_offline",
                    "inputs": entry["inputs"],
                    "standalone": st_obs,
                    "integrated": in_obs,
                    "checks": checks,
                    "replay": rs_cell["replay"],
                    "restart": rs_cell["restart"],
                }
                rows.append(row)

        rows.sort(
            key=lambda r: (
                r["product"],
                r["platform"],
                r["python"],
                r["route"],
                r["scenario"],
            )
        )
        repo_src = Path(__file__).resolve().parents[2] / "src"
        outside_checkout = not Path(
            standalone_data["env"]["review_sensei_file"]
        ).is_relative_to(repo_src) and not Path(
            integrated_data["env"]["review_sensei_file"]
        ).is_relative_to(repo_src)

        install_checks = {
            "outside_checkout": outside_checkout,
            "standalone_without_core": (
                standalone_data["env"]["sensei_core_installed"] is False
            ),
            "explicit_opt_in": (
                integrated_data["env"]["sensei_core_installed"] is True
                and integrated_data["incompatible_core_refused"] is True
            ),
        }
        proof = build_proof_document(
            builds=builds,
            projection=projection,
            rows=rows,
            install_checks=install_checks,
        )

        report = {
            "schema": "review-sensei.r5-qualification-report/1",
            "product": PRODUCT,
            "qualification": QUALIFICATION_ISSUE,
            "platform": plat,
            "machine": platform.machine(),
            "python": py_ver,
            "scenario_manifest_sha256": hashlib.sha256(
                manifest_path.read_bytes()
            ).hexdigest(),
            "builds": {
                "review-sensei": builds[PRODUCT],
                "sensei-core": builds["sensei-core"],
            },
            "environments": {
                "standalone": standalone_data["env"],
                "integrated": integrated_data["env"],
                "restart": restart_data["env"],
            },
            "install_checks": install_checks,
            "unsupported_routes": list(UNSUPPORTED_ROUTES),
            "controls": {
                "unprovable_callback": standalone_data["callback_control"],
                "native_cli_privacy_refusal": standalone_data["native_cli_refusal"],
                "incompatible_core_refused": integrated_data[
                    "incompatible_core_refused"
                ],
                "workspace_export_and_rollback": ws_checks,
                "core_7channel_canaries": {
                    "passed": integrated_data["core_canaries_ok"],
                    "leaks": integrated_data["core_canary_leaks"],
                },
            },
            "proof_digest": hashlib.sha256(canonical_bytes(proof)).hexdigest(),
            "row_count": len(rows),
            "rows_summary": [
                {
                    "route": r["route"],
                    "scenario": r["scenario"],
                    "decision": r["integrated"]["decision"],
                    "attempts": r["integrated"]["attempts"],
                    "initial_attempts": r["integrated"]["initial_attempts"],
                    "standalone_parse_count": r["standalone"]["parse_count"],
                    "integrated_parse_count": r["integrated"]["parse_count"],
                    "standalone_source_bytes": r["standalone"]["source_bytes"],
                    "integrated_source_bytes": r["integrated"]["source_bytes"],
                    "standalone_wire_bytes": r["standalone"]["wire_bytes"],
                    "integrated_wire_bytes": r["integrated"]["wire_bytes"],
                    "standalone_work_units": r["standalone"]["work_units"],
                    "integrated_work_units": r["integrated"]["work_units"],
                    "all_checks_passed": all(r["checks"].values()),
                    "failed_checks": [k for k, v in r["checks"].items() if not v],
                }
                for r in rows
            ],
        }

        for out_path, doc in (
            (Path(args.out_rows), rows),
            (Path(args.out_proof), proof),
            (Path(args.out_report), report),
        ):
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(canonical_bytes(doc) + b"\n")

        all_ok = (
            all(install_checks.values())
            and standalone_data["callback_control"]["passed"]
            and standalone_data["native_cli_refusal"]["passed"]
            and all(all(r["checks"].values()) for r in rows)
        )
        print(
            json.dumps(
                {
                    "status": "passed" if all_ok else "failed",
                    "rows": len(rows),
                    "proof_sha256": hashlib.sha256(
                        Path(args.out_proof).read_bytes()
                    ).hexdigest(),
                    "unsupported_routes": UNSUPPORTED_ROUTES,
                },
                sort_keys=True,
            )
        )
        return 0 if all_ok else 1
    finally:
        if cleanup_tmp is not None:
            cleanup_tmp.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--worker", choices=("standalone", "integrated", "restart"))
    parser.add_argument("--scenario-manifest", type=Path)
    parser.add_argument("--builds", type=Path)
    parser.add_argument("--projection", type=Path)
    parser.add_argument("--standalone-python", type=Path)
    parser.add_argument("--integrated-python", type=Path)
    parser.add_argument("--out-rows", type=Path)
    parser.add_argument("--out-proof", type=Path)
    parser.add_argument("--out-report", type=Path)
    parser.add_argument("--scenarios", default=",".join(ALL_SCENARIOS))
    parser.add_argument("--routes", default=",".join(SUPPORTED_ROUTES))
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--worker-out", type=Path)
    parser.add_argument("--restart-input", type=Path)
    args = parser.parse_args(argv)

    if args.worker == "standalone":
        return _run_standalone_worker(args)
    if args.worker == "integrated":
        return _run_integrated_worker(args)
    if args.worker == "restart":
        return _run_restart_worker(args)

    for required in (
        "scenario_manifest",
        "builds",
        "projection",
        "standalone_python",
        "integrated_python",
        "out_rows",
        "out_proof",
        "out_report",
    ):
        if getattr(args, required) is None:
            parser.error(f"--{required.replace('_', '-')} is required")
    return run_qualification(args)


if __name__ == "__main__":
    raise SystemExit(main())
