"""Integrated acceptance qualification for ReviewSensei v6 one-writer coordinator.

Exercises the real Cloudflare Worker (`deploy/cloudflare/src/worker.ts` +
`V6PrCoordinator`) over HTTPS + SQLite Durable Object storage, the wheel-installed
`review-sensei-github` binary inside an isolated clean venv, and a local TLS
simulated GitHub + OIDC/JWKS server. Never touches live GitHub or live Worker.
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import importlib.metadata as importlib_metadata
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import socketserver
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from functools import cached_property
from itertools import groupby
from pathlib import Path
from typing import Any
from unittest.mock import patch

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from review_sensei_github.v6_coordinator_client import build_v6_slot_key
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    DurableHoldRecord,
    GitHubThrottleCheckpoint,
    MaintainerStateRecord,
    NonSubmissionProofRecord,
    OwnerMarkerRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    WriteIntentRecord,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
    record_to_dict,
)

ROOT = Path(__file__).resolve().parents[2]
BRIDGE_PATH = ROOT / "tests" / "support" / "v6_worker_http_bridge.mjs"

OWNER = "octo"
REPO = "v6-pilot-fixture"
REPO_FULL = f"{OWNER}/{REPO}"
REPO_ID = 987654321
APP_ID = 12345
APP_SLUG = "reviewsensei"
BOT_LOGIN = "reviewsensei[bot]"
BOT_USER_ID = 777001
INSTALLATION_ID = 67890
HEAD_SHA = "a" * 40
HEAD_SHA_B = "d" * 40
BASE_SHA = "0" * 40


def _workflow_ref_for_sha(workflow_sha: str) -> str:
    """Return the exact pinned v6 workflow ref for ``workflow_sha``."""

    return (
        "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@"
        f"{workflow_sha}"
    )


SIGNING_KEY = "v6-integrated-acceptance-signing-key-material-32bytes"
WF_READ_TOKEN = "ghp_wf_readonly_acceptance_token_0001"
PROVIDER_API_KEY = "sk-test-v6-provider-key-0001"
OIDC_REQUEST_PREFIX = "actions-oidc-req:"
DEFAULT_PR_DIFF = (
    "diff --git a/src/app.py b/src/app.py\n"
    "--- a/src/app.py\n"
    "+++ b/src/app.py\n"
    "@@ -1,2 +1,3 @@\n"
    " def pick(items, idx):\n"
    "+    # validate index\n"
    "     return items[idx]\n"
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _iso_utc(dt: datetime | None = None) -> str:
    current = dt if dt is not None else datetime.now(tz=timezone.utc)
    return current.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_utc(raw: str) -> datetime:
    normalized = raw.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    return datetime.fromisoformat(normalized).astimezone(timezone.utc)


def _generate_tls_materials(target_dir: Path) -> tuple[Path, Path, Path]:
    """Generate an ephemeral CA and localhost/127.0.0.1 server certificate."""

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(tz=timezone.utc)
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "ReviewSensei Test Ephemeral CA")]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = target_dir / "ca.pem"
    cert_pem = target_dir / "server-cert.pem"
    key_pem = target_dir / "server-key.pem"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_pem.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return ca_pem, cert_pem, key_pem


def _sign_rs256_jwt(
    private_key: rsa.RSAPrivateKey,
    *,
    headers: dict[str, Any],
    claims: dict[str, Any],
) -> str:
    head_b64 = _b64url(json.dumps(headers, separators=(",", ":")).encode("utf-8"))
    body_b64 = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{head_b64}.{body_b64}".encode("ascii")
    sig = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{head_b64}.{body_b64}.{_b64url(sig)}"


def _verify_rs256_jwt(public_key: rsa.RSAPublicKey, token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("malformed_jwt")
    head_b64, body_b64, sig_b64 = parts
    padded_sig = sig_b64 + "=" * ((4 - len(sig_b64) % 4) % 4)
    sig = base64.urlsafe_b64decode(padded_sig.encode("ascii"))
    public_key.verify(
        sig,
        f"{head_b64}.{body_b64}".encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    padded_body = body_b64 + "=" * ((4 - len(body_b64) % 4) % 4)
    return json.loads(
        base64.urlsafe_b64decode(padded_body.encode("ascii")).decode("utf-8")
    )


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_direct_dep_name(req_str: str) -> str | None:
    """Return normalized distribution name if ``req_str`` applies to current env without extras."""

    try:
        from packaging.requirements import Requirement
    except ImportError:
        Requirement = None  # type: ignore[assignment,misc]

    if Requirement is not None:
        req = Requirement(req_str)
        if req.marker is not None:
            if "extra" in str(req.marker) or not req.marker.evaluate():
                return None
        return _normalize_dist_name(req.name)

    head, sep, marker = req_str.partition(";")
    if sep and "extra" in marker:
        return None
    match = re.match(r"^\s*([A-Za-z0-9._-]+)", head)
    return _normalize_dist_name(match.group(1)) if match else None


def _collect_transitive_deps(roots: tuple[str, ...]) -> list[str]:
    """Recursively resolve non-extra runtime dependencies starting from ``roots``."""

    visited = {_normalize_dist_name(root) for root in roots}
    queue = list(roots)
    deps: list[str] = []
    while queue:
        current = queue.pop(0)
        dist = importlib_metadata.distribution(current)
        for req_str in dist.requires or ():
            dep_name = _parse_direct_dep_name(req_str)
            if dep_name is None or dep_name in visited:
                continue
            visited.add(dep_name)
            deps.append(dep_name)
            queue.append(dep_name)
    return deps


def _select_compatible_wheel_tag(tags: list[str]) -> str:
    """Choose the highest-priority compatible tag from ``WHEEL`` metadata."""

    if not tags:
        return "py3-none-any"
    try:
        from packaging.tags import sys_tags
    except ImportError:
        return tags[0]
    rank = {str(t): idx for idx, t in enumerate(sys_tags())}
    compatible = [t for t in tags if t in rank]
    if compatible:
        return min(compatible, key=lambda t: rank[t])
    return tags[0]


def _materialize_installed_dist_wheel(dist_name: str, wheel_dir: Path) -> None:
    """Repack an already-installed distribution into ``wheel_dir`` for offline --no-index install."""

    dist = importlib_metadata.distribution(dist_name)
    files = list(dist.files or ())
    if not files:
        raise RuntimeError(
            f"cannot locate files for installed distribution {dist_name!r}"
        )
    wheel_meta = dist.read_text("WHEEL") or ""
    tags = [
        line.split(":", 1)[1].strip()
        for line in wheel_meta.splitlines()
        if line.startswith("Tag:") and line.split(":", 1)[1].strip()
    ]
    tag = _select_compatible_wheel_tag(tags)
    norm_name = re.sub(r"[-_.]+", "_", dist.metadata["Name"])
    wheel_path = wheel_dir / f"{norm_name}-{dist.version}-{tag}.whl"
    if wheel_path.exists():
        return

    dist_info_prefix = f"{norm_name}-{dist.version}.dist-info"
    top_record_arc = f"{dist_info_prefix}/RECORD"
    record_rows: list[str] = []
    seen_arcs: set[str] = set()
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in files:
            if "__pycache__" in rel.parts or ".." in rel.parts:
                continue
            src_path = Path(str(dist.locate_file(rel)))
            if not src_path.is_file():
                continue
            arcname = rel.as_posix()
            if arcname == top_record_arc or (
                "/" not in arcname.rsplit("/", 1)[0]
                and arcname.endswith(".dist-info/RECORD")
            ):
                continue
            if arcname in seen_arcs:
                continue
            seen_arcs.add(arcname)
            data = src_path.read_bytes()
            zf.writestr(arcname, data)
            digest = _b64url(hashlib.sha256(data).digest())
            record_rows.append(f"{arcname},sha256={digest},{len(data)}")
            if "/" not in arcname.rsplit("/", 1)[0] and arcname.endswith(
                ".dist-info/METADATA"
            ):
                dist_info_prefix = arcname.rsplit("/", 1)[0]
        record_arc = f"{dist_info_prefix}/RECORD"
        record_rows.append(f"{record_arc},,")
        zf.writestr(record_arc, "\n".join(record_rows) + "\n")


def _verify_install_provenance(
    *,
    expected_commit_sha: str,
    wheel_dir: Path,
    stdout_text: str,
    step_summary_path: Path,
) -> dict[str, str]:
    """Verify workflow install stdout and GITHUB_STEP_SUMMARY match exact commit and built wheels."""

    built_wheels = sorted(wheel_dir.glob("*.whl"))
    wheel_sha256_by_name = {
        whl.name: hashlib.sha256(whl.read_bytes()).hexdigest() for whl in built_wheels
    }
    if len(wheel_sha256_by_name) != 2:
        raise RuntimeError(
            "expected 2 built wheels from workflow install step, "
            f"found {len(wheel_sha256_by_name)}: {sorted(wheel_sha256_by_name)}"
        )
    has_core_wheel = any(
        whl.name.startswith("review_sensei-") and whl.name.endswith(".whl")
        for whl in built_wheels
    )
    has_github_wheel = any(
        whl.name.startswith("review_sensei_github-") and whl.name.endswith(".whl")
        for whl in built_wheels
    )
    if not (has_core_wheel and has_github_wheel):
        raise RuntimeError(
            "expected both review_sensei-*.whl and review_sensei_github-*.whl, "
            f"found {sorted(wheel_sha256_by_name)}"
        )
    if not step_summary_path.is_file():
        raise RuntimeError(
            f"workflow install step missing GITHUB_STEP_SUMMARY file: {step_summary_path}"
        )

    stdout_lines = stdout_text.splitlines()
    summary_lines = step_summary_path.read_text(encoding="utf-8").splitlines()

    expected_commit_line = f"review_sensei_v6_workflow_commit={expected_commit_sha}"
    stdout_commit_lines = [
        line
        for line in stdout_lines
        if line.startswith("review_sensei_v6_workflow_commit=")
    ]
    if stdout_commit_lines != [expected_commit_line]:
        raise RuntimeError(
            "workflow install step stdout commit provenance mismatch: "
            f"expected [{expected_commit_line!r}], got {stdout_commit_lines!r}"
        )
    summary_commit_lines = [
        line
        for line in summary_lines
        if line.startswith("- `review_sensei_v6_workflow_commit=")
    ]
    if summary_commit_lines != [f"- `{expected_commit_line}`"]:
        raise RuntimeError(
            "workflow install step summary commit provenance mismatch: "
            f"expected ['- `{expected_commit_line}`'], got {summary_commit_lines!r}"
        )

    for whl_name, whl_digest in wheel_sha256_by_name.items():
        expected_wheel_line = f"review_sensei_v6_wheel_sha256 {whl_name} {whl_digest}"
        stdout_wheel_lines = [
            line
            for line in stdout_lines
            if line.startswith(f"review_sensei_v6_wheel_sha256 {whl_name} ")
        ]
        if stdout_wheel_lines != [expected_wheel_line]:
            raise RuntimeError(
                "workflow install step stdout wheel hash mismatch: "
                f"expected [{expected_wheel_line!r}], got {stdout_wheel_lines!r}"
            )
        summary_wheel_lines = [
            line
            for line in summary_lines
            if line.startswith(f"- `review_sensei_v6_wheel_sha256 {whl_name} ")
        ]
        if summary_wheel_lines != [f"- `{expected_wheel_line}`"]:
            raise RuntimeError(
                "workflow install step summary wheel hash mismatch: "
                f"expected ['- `{expected_wheel_line}`'], got {summary_wheel_lines!r}"
            )
    return wheel_sha256_by_name


def _build_offline_venv_and_install(
    temp_root: Path,
) -> tuple[Path, Path, dict[str, Any]]:
    """Execute the actual `.github/workflows/review-sensei-v6.yml` install step via bash."""

    git_origin = temp_root / "workflow-origin"
    git_origin.mkdir(parents=True, exist_ok=True)
    ls_proc = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-co", "--exclude-standard", "-z"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    allowed_prefixes = (
        "pyproject.toml",
        "README.md",
        "LICENSE",
        "CHANGELOG.md",
        "src/",
        "packages/python/review-sensei-github/",
    )
    ignored_parts = {
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        "build",
        "dist",
    }
    for raw_rel in ls_proc.stdout.split(b"\x00"):
        if not raw_rel:
            continue
        rel_posix = raw_rel.decode("utf-8")
        if not (
            rel_posix in allowed_prefixes[:4]
            or rel_posix.startswith(allowed_prefixes[4])
            or rel_posix.startswith(allowed_prefixes[5])
        ):
            continue
        rel_path = Path(rel_posix)
        if (
            any(
                part in ignored_parts or part.endswith(".egg-info")
                for part in rel_path.parts
            )
            or rel_path.suffix == ".pyc"
        ):
            continue
        src_file = ROOT / rel_path
        if not src_file.is_file():
            continue
        dst_file = git_origin / rel_path
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dst_file)

    git_env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(temp_root),
        "XDG_CONFIG_HOME": str(temp_root / "xdg"),
        "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
        "GIT_AUTHOR_NAME": "ReviewSensei Test",
        "GIT_AUTHOR_EMAIL": "test@reviewsensei.invalid",
        "GIT_COMMITTER_NAME": "ReviewSensei Test",
        "GIT_COMMITTER_EMAIL": "test@reviewsensei.invalid",
    }
    git_flags = [
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "core.autocrlf=false",
    ]
    subprocess.run(
        ["git", *git_flags, "init"],
        cwd=str(git_origin),
        env=git_env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    subprocess.run(
        ["git", *git_flags, "add", "-A"],
        cwd=str(git_origin),
        env=git_env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            "git",
            *git_flags,
            "commit",
            "--no-verify",
            "--no-gpg-sign",
            "-m",
            "v6 workflow archive snapshot",
        ],
        cwd=str(git_origin),
        env=git_env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    commit_sha = subprocess.run(
        ["git", *git_flags, "rev-parse", "HEAD"],
        cwd=str(git_origin),
        env=git_env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ).stdout.strip()

    # Materialize offline wheelhouse containing PEP 517 build tools + runtime deps.
    wheelhouse = temp_root / "wheelhouse"
    wheelhouse.mkdir(parents=True, exist_ok=True)
    seed_dists = ("pip", "setuptools", "review-sensei", "review-sensei-github")
    for base_dep in ("pip", "setuptools"):
        _materialize_installed_dist_wheel(base_dep, wheelhouse)
    for dep_name in _collect_transitive_deps(seed_dists):
        _materialize_installed_dist_wheel(dep_name, wheelhouse)

    # Extract & qualify actual Steps 1, 2, and 3 from .github/workflows/review-sensei-v6.yml.
    wf_doc = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "review-sensei-v6.yml").read_text(
            encoding="utf-8"
        )
    )
    wf_steps = [step for job in wf_doc["jobs"].values() for step in job["steps"]]
    validate_step = next(
        step
        for step in wf_steps
        if step.get("name")
        == "Validate trusted v6 inputs and reject fork head execution"
    )
    checkout_step = next(
        step
        for step in wf_steps
        if step.get("name") == "Check out the same trusted policy as the planner"
    )
    if (
        checkout_step["with"].get("path") != "trusted-policy"
        or checkout_step["with"].get("ref") != "${{ needs.plan.outputs.policy }}"
        or not any(
            step.get("with", {}).get("ref")
            == "${{ github.event.repository.default_branch }}"
            for step in wf_doc["jobs"]["plan"]["steps"]
        )
    ):
        raise RuntimeError(
            "workflow checkout step must isolate policy under trusted-policy/"
        )
    install_step = next(
        step
        for step in wf_steps
        if step.get("name") == "Install ReviewSensei v6 runner"
    )
    install_script = str(install_step["run"])

    shim_bin = temp_root / "shim-bin"
    shim_bin.mkdir(parents=True, exist_ok=True)
    python_shim = shim_bin / "python"
    if not python_shim.exists():
        os.symlink(sys.executable, python_shim)

    runner_temp = temp_root / "runner-temp"
    runner_temp.mkdir(parents=True, exist_ok=True)
    bash_env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"PYTHONPATH", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL"}
    }
    validate_env = {
        **bash_env,
        "REPOSITORY": REPO_FULL,
        "REPOSITORY_ID": str(REPO_ID),
        "PULL_REQUEST": "51",
        "HEAD_SHA": HEAD_SHA,
        "HEAD_REPOSITORY": REPO_FULL,
        "OPERATION_ID": "op-validate-1",
        "EVENT_KIND": "pull_request",
        "EFFECT_KIND": "pr_review_publish",
    }
    val_ok = subprocess.run(
        ["bash", "-c", str(validate_step["run"])],
        cwd=str(temp_root),
        env=validate_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if val_ok.returncode != 0:
        raise RuntimeError(f"workflow input validation step failed: {val_ok.stderr}")
    val_fork = subprocess.run(
        ["bash", "-c", str(validate_step["run"])],
        cwd=str(temp_root),
        env={**validate_env, "HEAD_REPOSITORY": "external-actor/fork-repo"},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if val_fork.returncode == 0 or "fork" not in val_fork.stderr:
        raise RuntimeError(
            "workflow input validation failed to reject fork head repository"
        )

    # Step 2 equivalent: check out ONLY default branch policy snapshot into trusted-policy/.
    trusted_policy_checkout = temp_root / str(checkout_step["with"]["path"])
    subprocess.run(
        [
            "git",
            *git_flags,
            "clone",
            "--depth=1",
            str(git_origin),
            str(trusted_policy_checkout),
        ],
        check=True,
        env=git_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    trusted_policy_rev = subprocess.run(
        ["git", *git_flags, "rev-parse", "HEAD"],
        cwd=str(trusted_policy_checkout),
        env=git_env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ).stdout.strip()
    install_step_summary = runner_temp / "install-step-summary.md"
    bash_env.update(
        {
            "PATH": f"{shim_bin}:{os.environ.get('PATH', '')}",
            "HOME": str(temp_root),
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_STEP_SUMMARY": str(install_step_summary),
            "REVIEW_SENSEI_WORKFLOW_SHA": commit_sha,
            # Simulate the GitHub-provided reusable workflow identity. This
            # fixture qualifies ordinary source-built v6, not the stable lane.
            "REVIEW_SENSEI_WORKFLOW_REF": (
                "malsabbagh/review-sensei/.github/workflows/"
                "review-sensei-v6.yml@refs/tags/v6"
            ),
            "GITHUB_REPOSITORY": REPO_FULL,
            "GITHUB_REPOSITORY_ID": str(REPO_ID),
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{git_origin.resolve().as_uri()}.insteadOf",
            "GIT_CONFIG_VALUE_0": "https://github.com/malsabbagh/review-sensei.git",
            "PIP_NO_INDEX": "1",
            "PIP_FIND_LINKS": str(wheelhouse),
        }
    )
    proc = subprocess.run(
        ["bash", "-c", install_script],
        cwd=str(temp_root),
        env=bash_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"actual workflow install step failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )

    venv_dir = runner_temp / "review-sensei-v6-venv"
    built_wheel_dir = runner_temp / "review-sensei-v6-wheels"
    wheel_sha256_by_name = _verify_install_provenance(
        expected_commit_sha=commit_sha,
        wheel_dir=built_wheel_dir,
        stdout_text=proc.stdout,
        step_summary_path=install_step_summary,
    )
    worker_digest = hashlib.sha256()
    for ts_file in sorted((ROOT / "deploy" / "cloudflare" / "src").glob("*.ts")):
        worker_digest.update(ts_file.name.encode("utf-8"))
        worker_digest.update(ts_file.read_bytes())
    provenance: dict[str, Any] = {
        "workflow_commit_sha": commit_sha,
        "trusted_policy_revision": trusted_policy_rev,
        "wheel_sha256s": wheel_sha256_by_name,
        "wheel_dir": str(built_wheel_dir),
        "install_stdout": proc.stdout,
        "install_step_summary_path": str(install_step_summary),
        "worker_source_sha256": worker_digest.hexdigest(),
    }

    cli_bin = venv_dir / "bin" / "review-sensei-github"
    clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    help_proc = subprocess.run(
        [str(cli_bin), "v6-run", "--help"],
        check=True,
        cwd=str(temp_root),
        env=clean_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    for required_flag in ("--analyze-fresh-pr", "--policy-root", "--operation-id"):
        if required_flag not in help_proc.stdout:
            raise RuntimeError(f"v6-run --help missing expected flag {required_flag}")
    return venv_dir, cli_bin, provenance


@dataclass
class _CrashHook:
    method: str
    path: str
    runner: subprocess.Popen[Any]
    body_contains: str | None = None
    after_review_accept: bool = False
    triggered: bool = False
    coordinator: subprocess.Popen[str] | None = None

    def kill_children(self) -> None:
        self.runner.kill()
        if self.coordinator is not None:
            self.coordinator.kill()


@dataclass
class _DropReplyHook:
    method: str
    path: str
    triggered: bool = False


@dataclass
class _SimulatedGitHubState:
    oidc_key: rsa.RSAPrivateKey
    app_key: rsa.RSAPrivateKey
    workflow_sha: str
    private: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)
    requests_log: list[tuple[str, str]] = field(default_factory=list)
    check_runs: list[dict[str, Any]] = field(default_factory=list)
    graphql_mutation_attempts: int = 0
    unavailable_review_ids: set[int] = field(default_factory=set)
    active_tokens: dict[str, dict[str, Any]] = field(default_factory=dict)
    revoked_tokens: set[str] = field(default_factory=set)
    minted_tokens_history: list[str] = field(default_factory=list)
    runner_write_tokens: list[str] = field(default_factory=list)
    runner_mint_count: int = 0
    runner_mint_attempt_count: int = 0
    refuse_writer_mint: bool = False
    prs: dict[int, dict[str, Any]] = field(default_factory=dict)
    run_attempts: dict[tuple[str, int], dict[str, Any]] = field(default_factory=dict)
    private_current_run_readers: list[str] = field(default_factory=list)
    maintainer_dispatch_runs: set[str] = field(default_factory=set)
    next_comment_id: int = 1000
    next_review_id: int = 5000
    crash_hook: _CrashHook | None = None
    drop_reply_hook: _DropReplyHook | None = None
    trees: dict[tuple[str, bool], Any] = field(default_factory=dict)
    blobs: dict[str, bytes] = field(default_factory=dict)
    commits: dict[str, list[str]] = field(default_factory=dict)
    commit_dates: dict[str, str] = field(default_factory=dict)
    head_advance_after_comment_hook: tuple[int, str, str] | None = None
    reject_review_status: dict[int, tuple[int, dict[str, Any]]] = field(
        default_factory=dict
    )

    def store_blob(self, raw: bytes) -> str:
        sha = hashlib.sha1(
            f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False
        ).hexdigest()
        self.blobs[sha] = raw
        return sha

    def ensure_pr(
        self,
        pr_number: int,
        *,
        head_sha: str = HEAD_SHA,
        base_sha: str = BASE_SHA,
        title: str = "Fix bounds check",
        diff: str = DEFAULT_PR_DIFF,
    ) -> dict[str, Any]:
        with self.lock:
            pr = self.prs.get(pr_number)
            if pr is None:
                pr = {
                    "number": pr_number,
                    "head_sha": head_sha,
                    "base_sha": base_sha,
                    "merge_base_sha": base_sha,
                    "title": title,
                    "diff": diff,
                    "state": "open",
                    "comments": [],
                    "reviews": [],
                    "threads": [],
                }
                self.prs[pr_number] = pr
                if (base_sha, True) not in self.trees and (
                    base_sha,
                    False,
                ) not in self.trees:
                    base_blob_sha = self.store_blob(
                        b"def pick(items, idx):\n    return items[idx]\n"
                    )
                    self.trees[(base_sha, True)] = {
                        "sha": base_sha,
                        "truncated": False,
                        "tree": [
                            {
                                "path": "src/app.py",
                                "type": "blob",
                                "sha": base_blob_sha,
                                "mode": "100644",
                            }
                        ],
                    }
                if (head_sha, True) not in self.trees and (
                    head_sha,
                    False,
                ) not in self.trees:
                    head_blob_sha = self.store_blob(
                        b"def pick(items, idx):\n    # validate index\n    return items[idx]\n",
                    )
                    self.trees[(head_sha, True)] = {
                        "sha": head_sha,
                        "truncated": False,
                        "tree": [
                            {
                                "path": "src/app.py",
                                "type": "blob",
                                "sha": head_blob_sha,
                                "mode": "100644",
                            }
                        ],
                    }
                self.commits.setdefault(base_sha, [])
                self.commits.setdefault(head_sha, [base_sha])
            return pr

    def set_run_attempt(
        self,
        run_id: str,
        attempt: int,
        *,
        status: str,
        conclusion: str | None,
        head_sha: str = HEAD_SHA,
    ) -> None:
        with self.lock:
            self.run_attempts[(str(run_id), attempt)] = {
                "id": int(run_id),
                "run_attempt": attempt,
                "status": status,
                "conclusion": conclusion,
                "head_sha": head_sha,
            }

    def add_app_comment(self, pr_number: int, body: str) -> dict[str, Any]:
        with self.lock:
            pr = self.prs.setdefault(
                pr_number,
                {
                    "number": pr_number,
                    "head_sha": HEAD_SHA,
                    "state": "open",
                    "comments": [],
                    "reviews": [],
                    "threads": [],
                },
            )
            self.next_comment_id += 1
            cid = self.next_comment_id
            now_iso = _iso_utc()
            comment = {
                "id": cid,
                "body": body,
                "author_association": "NONE",
                "issue_url": f"https://api.github.com/repos/{OWNER}/{REPO}/issues/{pr_number}",
                "html_url": f"https://github.com/{REPO_FULL}/pull/{pr_number}#issuecomment-{cid}",
                "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
                "performed_via_github_app": {"id": APP_ID, "slug": APP_SLUG},
                "created_at": now_iso,
                "updated_at": now_iso,
            }
            pr["comments"].append(comment)
            return comment

    def oidc_jwks(self) -> dict[str, Any]:
        pub_nums = self.oidc_key.public_key().public_numbers()
        n_len = (pub_nums.n.bit_length() + 7) // 8
        e_len = (pub_nums.e.bit_length() + 7) // 8
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "test-oidc-key-1",
                    "use": "sig",
                    "alg": "RS256",
                    "n": _b64url(pub_nums.n.to_bytes(n_len, "big")),
                    "e": _b64url(pub_nums.e.to_bytes(e_len, "big")),
                }
            ]
        }

    def issue_oidc_jwt(
        self,
        *,
        run_id: str,
        run_attempt: int,
        pr_number: int = 42,
        repository: str = REPO_FULL,
        repository_id: int = REPO_ID,
        workflow_sha: str | None = None,
        job_workflow_ref: str | None = None,
        audience: str = "sts.reviewsensei.dev",
    ) -> str:
        effective_workflow_sha = (
            workflow_sha if workflow_sha is not None else self.workflow_sha
        )
        effective_job_workflow_ref = (
            job_workflow_ref
            if job_workflow_ref is not None
            else _workflow_ref_for_sha(effective_workflow_sha)
        )
        now = int(time.time())
        repo_owner = repository.split("/", 1)[0]
        claims = {
            "iss": "https://token.actions.githubusercontent.com",
            "aud": audience,
            "exp": now + 300,
            "iat": now - 5,
            "nbf": now - 5,
            "sub": f"repo:{repository}:pull_request",
            "jti": secrets.token_hex(12),
            "repository": repository,
            "repository_owner": repo_owner,
            "repository_id": str(repository_id),
            "actor": "octocat",
            "actor_id": "100",
            "event_name": "pull_request",
            "workflow": "ReviewSensei v6",
            "workflow_ref": effective_job_workflow_ref,
            "workflow_sha": effective_workflow_sha,
            "job_workflow_ref": effective_job_workflow_ref,
            "job_workflow_sha": effective_workflow_sha,
            "ref": f"refs/pull/{pr_number}/merge",
            "sha": HEAD_SHA,
            "run_id": str(run_id),
            "run_number": "1",
            "run_attempt": str(run_attempt),
            "runner_environment": "github-hosted",
        }
        if str(run_id) in self.maintainer_dispatch_runs:
            claims.update(
                event_name="workflow_dispatch",
                ref="refs/heads/main",
                sub=f"repo:{repository}:ref:refs/heads/main",
            )
        return _sign_rs256_jwt(
            self.oidc_key,
            headers={"alg": "RS256", "typ": "JWT", "kid": "test-oidc-key-1"},
            claims=claims,
        )


class _QuietThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Expected when SIGKILL kills a runner mid-request during crash tests.
        return


def _make_github_handler(
    state: _SimulatedGitHubState,
) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(
            self,
            status: int,
            payload: Any,
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload).encode("utf-8")
            if extra_headers:
                for hk, hv in extra_headers.items():
                    if "\r" in hk or "\n" in hk or "\r" in hv or "\n" in hv:
                        raise ValueError("header injection rejected")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(raw)

        def _send_empty(self, status: int) -> None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _read_json_body(self) -> Any:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            return json.loads(raw.decode("utf-8")) if raw else {}

        def _bearer_token(self) -> str:
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                return auth[len("Bearer ") :].strip()
            return ""

        def _require_app_jwt(self) -> bool:
            token = self._bearer_token()
            if not token:
                return False
            try:
                claims = _verify_rs256_jwt(state.app_key.public_key(), token)
                return str(claims.get("iss")) == str(APP_ID)
            except Exception:
                return False

        def _authenticate_rest(self, *, write: bool) -> tuple[bool, int, str]:
            token = self._bearer_token()
            if token == WF_READ_TOKEN:
                if write:
                    return False, 403, "workflow_token_read_only"
                return True, 200, "workflow"
            with state.lock:
                meta = state.active_tokens.get(token)
                if meta is None or meta["revoked"]:
                    return False, 401, "bad_credentials"
                expires_dt = _parse_iso_utc(str(meta["expires_at"]))
                if datetime.now(tz=timezone.utc) >= expires_dt:
                    return False, 401, "token_expired"
                return True, 200, "app"

        def _maybe_trigger_crash(
            self,
            method: str,
            path: str,
            body_text: str | None = None,
            *,
            after_review_accept: bool = False,
        ) -> bool:
            with state.lock:
                hook = state.crash_hook
                if hook is None or hook.triggered:
                    return False
                if hook.method != method or hook.path != path:
                    return False
                if hook.after_review_accept != after_review_accept:
                    return False
                if hook.body_contains is not None and (
                    body_text is None or hook.body_contains not in body_text
                ):
                    return False
                hook.triggered = True
            hook.kill_children()
            return True

        def _should_drop_reply(self, method: str, path: str) -> bool:
            with state.lock:
                hook = state.drop_reply_hook
                if hook is None or hook.triggered:
                    return False
                if hook.method != method or hook.path != path:
                    return False
                hook.triggered = True
                return True

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            with state.lock:
                state.requests_log.append(("GET", path))

            if path == "/.well-known/jwks":
                self._send_json(200, state.oidc_jwks())
                return

            if path == "/oidc/token":
                bearer = self._bearer_token()
                if not bearer.startswith(OIDC_REQUEST_PREFIX):
                    self._send_json(403, {"error": "unauthorized_oidc_request"})
                    return
                spec = bearer[len(OIDC_REQUEST_PREFIX) :]
                parts = dict(
                    item.split("=", 1) for item in spec.split(",") if "=" in item
                )
                aud = (query.get("audience") or ["sts.reviewsensei.dev"])[0]
                jwt_val = state.issue_oidc_jwt(
                    run_id=parts.get("run_id", "1"),
                    run_attempt=int(parts.get("run_attempt", "1")),
                    pr_number=int(parts.get("pr_number", "42")),
                    repository=parts.get("repository", REPO_FULL),
                    repository_id=int(parts.get("repository_id", str(REPO_ID))),
                    workflow_sha=parts.get("workflow_sha"),
                    job_workflow_ref=parts.get("job_workflow_ref"),
                    audience=aud,
                )
                self._send_json(200, {"value": jwt_val})
                return

            if path == "/app":
                if not self._require_app_jwt():
                    self._send_json(401, {"message": "Bad credentials"})
                    return
                self._send_json(
                    200, {"id": APP_ID, "slug": APP_SLUG, "name": "ReviewSensei"}
                )
                return

            if path == f"/repos/{REPO_FULL}/installation":
                if not self._require_app_jwt():
                    self._send_json(401, {"message": "Bad credentials"})
                    return
                self._send_json(
                    200,
                    {
                        "id": INSTALLATION_ID,
                        "repository_selection": "selected",
                        "permissions": {
                            "actions": "read",
                            "checks": "write",
                            "contents": "read",
                            "issues": "write",
                            "pull_requests": "write",
                        },
                    },
                )
                return

            ok, status, reader = self._authenticate_rest(write=False)
            if not ok:
                self._send_json(status, {"message": "Bad credentials"})
                return

            if state.private and path.startswith(f"/repos/{REPO_FULL}/actions/runs/"):
                with state.lock:
                    if reader == "workflow":
                        actions_read = True
                    else:
                        permissions = state.active_tokens[self._bearer_token()][
                            "permissions"
                        ]
                        actions_read = permissions.get("actions") in {"read", "write"}
                        reader = (
                            "writer"
                            if "write" in permissions.values()
                            else "read-only app"
                        )
                    if "/attempts/" not in path:
                        state.private_current_run_readers.append(reader)
                if not actions_read:
                    self._send_json(
                        403, {"message": "Resource not accessible by integration"}
                    )
                    return

            if path == f"/repos/{REPO_FULL}":
                self._send_json(
                    200,
                    {
                        "id": REPO_ID,
                        "name": REPO,
                        "full_name": REPO_FULL,
                        "fork": False,
                        "private": state.private,
                        "owner": {"id": 1, "login": OWNER, "type": "User"},
                    },
                )
                return

            pr_match = re.fullmatch(rf"/repos/{re.escape(REPO_FULL)}/pulls/(\d+)", path)
            if pr_match:
                pr_num = int(pr_match.group(1))
                pr = state.ensure_pr(pr_num)
                if "application/vnd.github.v3.diff" in self.headers.get("Accept", ""):
                    diff_bytes = str(pr.get("diff", DEFAULT_PR_DIFF)).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(diff_bytes)))
                    self.end_headers()
                    self.wfile.write(diff_bytes)
                    return
                self._send_json(
                    200,
                    {
                        "id": pr_num,
                        "number": pr_num,
                        "title": pr.get("title", "Fix bounds check"),
                        "state": pr["state"],
                        "draft": False,
                        "user": pr.get("user"),
                        "head": {
                            "ref": pr.get("head_ref", "feat/bounds-fix"),
                            "sha": pr["head_sha"],
                            "repo": {
                                "id": REPO_ID,
                                "full_name": REPO_FULL,
                                "fork": False,
                            },
                        },
                        "base": {
                            "ref": pr.get("base_ref", "main"),
                            "sha": pr.get("base_sha", BASE_SHA),
                            "repo": {
                                "id": REPO_ID,
                                "full_name": REPO_FULL,
                                "fork": False,
                            },
                        },
                    },
                )
                return

            if (
                path == f"/repos/{REPO_FULL}/collaborators/octocat/permission"
                and state.maintainer_dispatch_runs
            ):
                self._send_json(200, {"permission": "maintain", "user": {"id": 100}})
                return

            pr_files_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/pulls/(\d+)/files", path
            )
            if pr_files_match:
                self._send_json(200, [])
                return

            attempt_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/actions/runs/(\d+)/attempts/(\d+)",
                path,
            )
            if attempt_match:
                if self._maybe_trigger_crash("GET", path):
                    return
                run_id, attempt = attempt_match.group(1), int(attempt_match.group(2))
                with state.lock:
                    info = state.run_attempts.get((run_id, attempt))
                if info is None:
                    self._send_json(404, {"message": "Not Found"})
                    return
                self._send_json(200, info)
                return

            run_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/actions/runs/(\d+)", path
            )
            if run_match:
                run_id = run_match.group(1)
                with state.lock:
                    candidates = [
                        v
                        for (rid, _att), v in state.run_attempts.items()
                        if rid == run_id
                    ]
                if not candidates:
                    self._send_json(404, {"message": "Not Found"})
                    return
                self._send_json(200, candidates[-1])
                return

            compare_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/compare/([0-9a-f]{{40}})\.\.\.([0-9a-f]{{40}})",
                path,
            )
            if compare_match:
                base_arg, head_arg = compare_match.group(1), compare_match.group(2)
                with state.lock:
                    pr = next(
                        (
                            p
                            for p in state.prs.values()
                            if p["head_sha"] == head_arg
                            or p.get("analysis_head_sha") == head_arg
                        ),
                        None,
                    )
                if pr is None:
                    pr = state.ensure_pr(1, head_sha=head_arg, base_sha=base_arg)
                merge_base = str(pr.get("merge_base_sha") or base_arg)
                with state.lock:
                    base_tree = state.trees.get((base_arg, True))
                    head_tree = state.trees.get((head_arg, True))
                trees_identical = (
                    base_arg != pr.get("base_sha")
                    and isinstance(base_tree, dict)
                    and isinstance(head_tree, dict)
                    and [
                        (e.get("path"), e.get("sha")) for e in base_tree.get("tree", [])
                    ]
                    == [
                        (e.get("path"), e.get("sha")) for e in head_tree.get("tree", [])
                    ]
                )
                if "application/vnd.github.v3.diff" in self.headers.get("Accept", ""):
                    diff_bytes = (
                        b""
                        if trees_identical
                        else str(pr.get("diff", DEFAULT_PR_DIFF)).encode("utf-8")
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(diff_bytes)))
                    self.end_headers()
                    self.wfile.write(diff_bytes)
                    return
                if trees_identical:
                    self._send_json(
                        200,
                        {
                            "merge_base_commit": {"sha": base_arg},
                            "base_commit": {"sha": base_arg},
                            "status": "identical",
                            "commits": [],
                            "files": [],
                        },
                    )
                    return
                page = int((query.get("page") or ["1"])[0])
                per_page = int((query.get("per_page") or ["250"])[0])
                commits_list = list(pr.get("compare_commits") or [{"sha": head_arg}])
                start = max(0, (page - 1) * per_page)
                commits_slice = commits_list[start : start + per_page]
                if page >= 2:
                    page2_status = pr.get("compare_page2_status")
                    if page2_status is not None:
                        self._send_json(
                            int(page2_status),
                            {"message": "compare page 2 unavailable"},
                        )
                        return
                    self._send_json(
                        200,
                        {
                            "merge_base_commit": {"sha": merge_base},
                            "base_commit": {"sha": merge_base},
                            "status": "ahead",
                            "commits": commits_slice,
                        },
                    )
                    return
                default_patch = "@@ -1,2 +1,3 @@\n def pick(items, idx):\n+    # validate index\n     return items[idx]\n"
                files = pr.get("compare_files")
                if files is None:
                    files = [
                        {
                            "filename": "src/app.py",
                            "status": "modified",
                            "patch": default_patch,
                        }
                    ]
                if pr.get("compare_json_oversized"):
                    oversized_files = [
                        {
                            "filename": "src/oversized.py",
                            "status": "modified",
                            "patch": "+" + ("z" * (530 * 1024)),
                        }
                    ]
                    self._send_json(
                        200,
                        {
                            "merge_base_commit": {"sha": merge_base},
                            "base_commit": {"sha": merge_base},
                            "status": "ahead",
                            "commits": commits_slice,
                            "files": oversized_files,
                        },
                    )
                    return
                self._send_json(
                    200,
                    {
                        "merge_base_commit": {"sha": merge_base},
                        "base_commit": {"sha": merge_base},
                        "status": "ahead",
                        "commits": commits_slice,
                        "files": files,
                    },
                )
                return

            commit_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/git/commits/([0-9a-f]{{40}})", path
            )
            if commit_match:
                commit_sha = commit_match.group(1)
                with state.lock:
                    parent_shas = state.commits.get(commit_sha)
                    commit_date = state.commit_dates.get(
                        commit_sha, "2026-11-27T00:00:00Z"
                    )
                if parent_shas is None:
                    self._send_json(404, {"message": "Not Found"})
                    return
                self._send_json(
                    200,
                    {
                        "sha": commit_sha,
                        "tree": {"sha": commit_sha},
                        "committer": {"date": commit_date},
                        "parents": [{"sha": p} for p in parent_shas],
                    },
                )
                return

            tree_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/git/trees/([0-9a-f]{{40}})", path
            )
            if tree_match:
                tree_sha = tree_match.group(1)
                recursive = query.get("recursive", ["0"])[0] == "1"
                with state.lock:
                    payload = state.trees.get((tree_sha, recursive))
                    if payload is None and recursive:
                        payload = state.trees.get((tree_sha, False))
                if payload is None:
                    self._send_json(404, {"message": "Not Found"})
                    return
                self._send_json(200, payload)
                return

            blob_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/git/blobs/([0-9a-f]{{40}})", path
            )
            if blob_match:
                blob_sha = blob_match.group(1)
                with state.lock:
                    raw = state.blobs.get(blob_sha)
                if raw is None:
                    self._send_json(404, {"message": "Not Found"})
                    return
                if self.headers.get("Accept") == "application/vnd.github.raw+json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self._send_json(
                    200,
                    {
                        "sha": blob_sha,
                        "size": len(raw),
                        "encoding": "base64",
                        "content": base64.b64encode(raw).decode("ascii"),
                    },
                )
                return

            comments_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/issues/(\d+)/comments", path
            )
            if comments_match:
                pr_num = int(comments_match.group(1))
                pr = state.ensure_pr(pr_num)
                since_list = query.get("since")
                since_dt = _parse_iso_utc(since_list[0]) if since_list else None
                per_page = int((query.get("per_page") or ["100"])[0])
                page = int((query.get("page") or ["1"])[0])
                with state.lock:
                    items = list(pr["comments"])
                if since_dt is not None:
                    items = [
                        c for c in items if _parse_iso_utc(c["updated_at"]) >= since_dt
                    ]
                start = (page - 1) * per_page
                slice_items = items[start : start + per_page]
                if (
                    self.headers.get("X-Reviewsensei-Bridge-Origin")
                    == "https://api.github.com"
                ):
                    app_issue_url = (
                        f"https://api.github.com/repos/{REPO_FULL}/issues/{pr_num}"
                    )
                    slice_items = [
                        {**c, "issue_url": app_issue_url} for c in slice_items
                    ]
                headers: dict[str, str] | None = None
                if start + per_page < len(items):
                    safe_comments_path = (
                        f"/repos/{REPO_FULL}/issues/{int(pr_num)}/comments"
                    )
                    headers = {
                        "Link": (
                            f"<https://api.github.com{safe_comments_path}"
                            f"?per_page={int(per_page)}&page={int(page) + 1}"
                            '&sort=created&direction=asc>; rel="next"'
                        )
                    }
                if pr.get("incomplete_comment_page"):
                    # Complete HTTP framing around JSON missing its closing bracket.
                    raw = json.dumps(slice_items).encode()[:-1]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self._send_json(200, slice_items, extra_headers=headers)
                return

            single_comment_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/issues/comments/(\d+)", path
            )
            if single_comment_match:
                cid = int(single_comment_match.group(1))
                with state.lock:
                    matches = [
                        (pr_num, c)
                        for pr_num, pr in state.prs.items()
                        for c in pr["comments"]
                        if c["id"] == cid
                    ]
                if len(matches) > 1:
                    self._send_json(500, {"message": "duplicate_simulated_comment_id"})
                    return
                if not matches:
                    self._send_json(404, {"message": "Not Found"})
                    return
                found_pr_num, found = matches[0]
                if (
                    self.headers.get("X-Reviewsensei-Bridge-Origin")
                    == "https://api.github.com"
                ):
                    found = {
                        **found,
                        "issue_url": (
                            f"https://api.github.com/repos/{REPO_FULL}"
                            f"/issues/{found_pr_num}"
                        ),
                    }
                self._send_json(200, found)
                return

            reviews_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/pulls/(\d+)/reviews", path
            )
            if reviews_match:
                pr_num = int(reviews_match.group(1))
                pr = state.ensure_pr(pr_num)
                per_page = int((query.get("per_page") or ["100"])[0])
                page = int((query.get("page") or ["1"])[0])
                with state.lock:
                    items = list(pr["reviews"])
                start = (page - 1) * per_page
                headers = None
                if start + per_page < len(items):
                    safe_reviews_path = (
                        f"/repos/{REPO_FULL}/pulls/{int(pr_num)}/reviews"
                    )
                    headers = {
                        "Link": (
                            f"<https://api.github.com{safe_reviews_path}"
                            f'?per_page={int(per_page)}&page={int(page) + 1}>; rel="next"'
                        )
                    }
                self._send_json(
                    200, items[start : start + per_page], extra_headers=headers
                )
                return

            single_review_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/pulls/(\d+)/reviews/(\d+)", path
            )
            if single_review_match:
                pr_num = int(single_review_match.group(1))
                rid = int(single_review_match.group(2))
                pr = state.ensure_pr(pr_num)
                with state.lock:
                    found = next((r for r in pr["reviews"] if r["id"] == rid), None)
                    if rid in state.unavailable_review_ids:
                        found = None
                if found is None:
                    self._send_json(404, {"message": "Not Found"})
                    return
                self._send_json(200, found)
                return

            if re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/pulls/(\d+)/comments", path
            ):
                self._send_json(200, [])
                return

            check_runs_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/commits/([0-9a-f]{{40}})/check-runs",
                path,
            )
            if check_runs_match:
                head = check_runs_match.group(1)
                with state.lock:
                    checks = [c for c in state.check_runs if c["head_sha"] == head]
                self._send_json(200, {"total_count": len(checks), "check_runs": checks})
                return

            self._send_json(404, {"message": "Not Found"})

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            with state.lock:
                state.requests_log.append(("POST", path))

            if path == f"/app/installations/{INSTALLATION_ID}/access_tokens":
                if not self._require_app_jwt():
                    self._send_json(401, {"message": "Bad credentials"})
                    return
                body = self._read_json_body()
                perms = dict(body.get("permissions") or {})
                perms.setdefault("metadata", "read")
                if "write" in perms.values():
                    with state.lock:
                        state.runner_mint_attempt_count += 1
                if state.refuse_writer_mint and "write" in perms.values():
                    self._send_json(422, {"message": "Fixture mint refused"})
                    return
                tok = f"ghs_v6_accept_{secrets.token_hex(16)}"
                expires_at = _iso_utc(
                    datetime.now(tz=timezone.utc) + timedelta(hours=1)
                )
                with state.lock:
                    state.active_tokens[tok] = {
                        "permissions": perms,
                        "expires_at": expires_at,
                        "revoked": False,
                    }
                    state.minted_tokens_history.append(tok)
                    # Issuance happens at the provider before the runner receives a reply.
                    if any(v == "write" for v in perms.values()):
                        state.runner_write_tokens.append(tok)
                        state.runner_mint_count += 1
                if self._maybe_trigger_crash("POST", path, json.dumps(perms)):
                    return
                self._send_json(
                    201,
                    {
                        "token": tok,
                        "expires_at": expires_at,
                        "permissions": perms,
                    },
                )
                return

            if path == "/graphql":
                body = self._read_json_body()
                query_text = str(body.get("query") or "")
                document = query_text.lstrip()
                is_mutation = bool(re.match(r"mutation\b", document))
                if is_mutation:
                    with state.lock:
                        state.graphql_mutation_attempts += 1
                ok, status, caller = self._authenticate_rest(write=is_mutation)
                if not ok:
                    self._send_json(
                        status,
                        {
                            "message": "Resource not accessible by integration"
                            if status == 403
                            else "Bad credentials"
                        },
                    )
                    return
                raw_variables = body.get("variables")
                variables = raw_variables if isinstance(raw_variables, dict) else {}
                if caller == "workflow" and not (
                    body.get("operationName") == "V6PostDeliveryThreads"
                    and document.startswith("query ")
                    and variables.get("owner") == OWNER
                    and variables.get("name") == REPO
                    and variables.get("number") in state.prs
                ):
                    self._send_json(403, {"message": "Unsupported workflow query"})
                    return
                if is_mutation and "resolveReviewThread" in query_text:
                    input_obj = variables.get("input")
                    thread_id = (
                        input_obj.get("threadId")
                        if isinstance(input_obj, dict)
                        else None
                    )
                    resolved = False
                    with state.lock:
                        for pr in state.prs.values():
                            for node in pr.get("threads", ()):
                                if node.get("id") == thread_id:
                                    node["isResolved"] = True
                                    resolved = True
                    if not resolved:
                        self._send_json(
                            200,
                            {
                                "data": {"resolveReviewThread": None},
                                "errors": [{"message": "Thread not found"}],
                            },
                        )
                        return
                    self._send_json(
                        200,
                        {
                            "data": {
                                "resolveReviewThread": {
                                    "thread": {"id": thread_id, "isResolved": True}
                                }
                            }
                        },
                    )
                    return
                pr_num = int(variables.get("number") or 0)
                pr = state.ensure_pr(pr_num)
                with state.lock:
                    head_ref_oid = pr["head_sha"]
                    threads = [dict(node) for node in pr.get("threads", ())]
                first = int(variables.get("first") or 100)
                after = variables.get("after")
                start_idx = (
                    int(after) if isinstance(after, str) and after.isdigit() else 0
                )
                page_nodes = threads[start_idx : start_idx + first]
                next_idx = start_idx + len(page_nodes)
                has_next = next_idx < len(threads)
                self._send_json(
                    200,
                    {
                        "data": {
                            "repository": {
                                "pullRequest": {
                                    "headRefOid": head_ref_oid,
                                    "reviewThreads": {
                                        "nodes": page_nodes,
                                        "pageInfo": {
                                            "hasNextPage": has_next,
                                            "endCursor": str(next_idx)
                                            if has_next
                                            else None,
                                        },
                                    },
                                }
                            }
                        }
                    },
                )
                return

            ok, status, _ = self._authenticate_rest(write=True)
            if not ok:
                self._send_json(
                    status,
                    {
                        "message": "Resource not accessible by integration"
                        if status == 403
                        else "Bad credentials"
                    },
                )
                return

            body = self._read_json_body()
            body_str = json.dumps(body)

            if path == f"/repos/{REPO_FULL}/check-runs":
                with state.lock:
                    check = {
                        **body,
                        "id": len(state.check_runs) + 1,
                        "app": {"id": APP_ID},
                    }
                    state.check_runs.append(check)
                self._send_json(201, check)
                return

            comments_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/issues/(\d+)/comments", path
            )
            if comments_match:
                if self._maybe_trigger_crash("POST", path, body_str):
                    return
                pr_num = int(comments_match.group(1))
                created = state.add_app_comment(pr_num, str(body.get("body", "")))
                with state.lock:
                    hook = state.head_advance_after_comment_hook
                    if (
                        hook is not None
                        and hook[0] == pr_num
                        and hook[1] in str(body.get("body", ""))
                    ):
                        state.prs[pr_num]["head_sha"] = hook[2]
                        state.head_advance_after_comment_hook = None
                if self._maybe_trigger_crash(
                    "POST", path, body_str, after_review_accept=True
                ):
                    return
                self._send_json(201, created)
                return

            reviews_match = re.fullmatch(
                rf"/repos/{re.escape(REPO_FULL)}/pulls/(\d+)/reviews", path
            )
            if reviews_match:
                if self._maybe_trigger_crash("POST", path, body_str):
                    return
                pr_num = int(reviews_match.group(1))
                with state.lock:
                    rejection = state.reject_review_status.get(pr_num)
                if rejection is not None:
                    self._send_json(rejection[0], rejection[1])
                    return
                pr = state.ensure_pr(pr_num)
                with state.lock:
                    state.next_review_id += 1
                    rid = state.next_review_id
                    commit_id = str(body.get("commit_id", HEAD_SHA))
                    review = {
                        "id": rid,
                        "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
                        "state": {
                            "COMMENT": "COMMENTED",
                            "APPROVE": "APPROVED",
                            "REQUEST_CHANGES": "CHANGES_REQUESTED",
                        }.get(str(body.get("event", "COMMENT")), "COMMENTED"),
                        "body": str(body.get("body", "")),
                        "commit_id": commit_id,
                        "pull_request_url": f"https://api.github.com/repos/{OWNER}/{REPO}/pulls/{pr_num}",
                        "performed_via_github_app": {"id": APP_ID, "slug": APP_SLUG},
                    }
                    pr["reviews"].append(review)
                    for inline in body.get("comments") or ():
                        if not isinstance(inline, dict):
                            continue
                        state.next_comment_id += 1
                        root = {
                            "databaseId": state.next_comment_id,
                            "body": str(inline.get("body", "")),
                            "author": {"login": APP_SLUG, "__typename": "Bot"},
                            "originalCommit": {"oid": commit_id},
                            "pullRequestReview": {
                                "databaseId": rid,
                                "commit": {"oid": commit_id},
                            },
                        }
                        pr.setdefault("threads", []).append(
                            {
                                "id": f"thread-{state.next_comment_id}",
                                "isResolved": False,
                                "path": inline.get("path"),
                                "diffSide": inline.get("side") or "RIGHT",
                                "originalLine": inline.get("line"),
                                "comments": {"nodes": [root]},
                            }
                        )
                if self._maybe_trigger_crash(
                    "POST", path, body_str, after_review_accept=True
                ):
                    return
                if self._should_drop_reply("POST", path):
                    self.close_connection = True
                    try:
                        self.connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    return
                self._send_json(200, review)
                return

            self._send_json(404, {"message": "Not Found"})

        def do_DELETE(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            with state.lock:
                state.requests_log.append(("DELETE", path))
            if path != "/installation/token":
                self._send_json(404, {"message": "Not Found"})
                return
            token = self._bearer_token()
            with state.lock:
                meta = state.active_tokens.get(token)
                if meta is None or meta["revoked"]:
                    self._send_json(401, {"message": "Bad credentials"})
                    return
                meta["revoked"] = True
                state.revoked_tokens.add(token)
            self._send_empty(204)

    return Handler


@dataclass
class _MockOpenAIProviderState:
    expected_diff_line: str | None = None
    saw_expected_diff: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)
    calls: int = 0
    request_sizes: list[int] = field(default_factory=list)
    expected_api_key: str = PROVIDER_API_KEY
    model: str = "gpt-4o-mini"
    comment_path: str = "src/app.py"
    large_envelope_comments: int = 0
    review_for_prompt: Callable[[str], dict[str, Any]] | None = None
    invalid_review: bool = False


def _make_openai_provider_handler(
    provider_state: _MockOpenAIProviderState,
) -> type[http.server.BaseHTTPRequestHandler]:
    class ProviderHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(
            self,
            status: int,
            payload: Any,
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload).encode("utf-8")
            if extra_headers:
                for hk, hv in extra_headers.items():
                    if "\r" in hk or "\n" in hk or "\r" in hv or "\n" in hv:
                        raise ValueError("header injection rejected")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path != "/v1/chat/completions":
                self._send_json(404, {"error": "not_found"})
                return
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {provider_state.expected_api_key}":
                self._send_json(401, {"error": "unauthorized"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b""
            try:
                req_json = json.loads(raw_body.decode("utf-8")) if raw_body else None
            except Exception:
                req_json = None
            if (
                not isinstance(req_json, dict)
                or not isinstance(req_json.get("model"), str)
                or not req_json["model"].strip()
                or not isinstance(req_json.get("messages"), list)
                or not req_json["messages"]
            ):
                self._send_json(400, {"error": "invalid_request"})
                return
            with provider_state.lock:
                provider_state.calls += 1
                provider_state.request_sizes.append(len(raw_body))
                call_num = provider_state.calls
                if provider_state.expected_diff_line is not None:
                    provider_state.saw_expected_diff |= any(
                        provider_state.expected_diff_line
                        in str(message.get("content", ""))
                        for message in req_json["messages"]
                    )
            if provider_state.large_envelope_comments > 0:
                comments_list = []
                for idx in range(provider_state.large_envelope_comments):
                    entropy = "".join(
                        hashlib.sha256(f"{call_num}:{idx}:{blk}".encode()).hexdigest()
                        for blk in range(180)
                    )
                    comments_list.append(
                        {
                            "path": provider_state.comment_path,
                            "line": 2 + idx,
                            "body": f"Finding #{idx}: {entropy[:11500]}",
                            "blocking": False,
                            "severity": "medium",
                            "fix_effort": "small",
                            "category": "correctness",
                        }
                    )
            else:
                comments_list = [
                    {
                        "path": provider_state.comment_path,
                        "line": 2,
                        "body": "Ensure `idx` is within `[0, len(items))` before indexing.",
                        "blocking": False,
                        "severity": "medium",
                        "fix_effort": "small",
                        "category": "correctness",
                    }
                ]
            review_json = json.dumps(
                {
                    "summary": f"ReviewSensei analysis pass #{call_num}: validate index bounds.",
                    "comments": comments_list,
                    "learning_proposals": [],
                }
            )
            if provider_state.review_for_prompt is not None:
                prompt = "\n".join(
                    str(message["content"]) for message in req_json["messages"]
                )
                review_json = json.dumps(provider_state.review_for_prompt(prompt))
            self._send_json(
                200,
                {
                    "id": f"chatcmpl-v6-test-{call_num}",
                    "object": "chat.completion",
                    "model": provider_state.model,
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
                                "content": "incomplete"
                                if provider_state.invalid_review
                                else review_json,
                            },
                            "finish_reason": "stop",
                        }
                    ],
                },
            )

    return ProviderHandler


def _large_file_fixture(
    state: _SimulatedGitHubState, path: str, count: int
) -> tuple[str, dict[str, str], str, str]:
    """Hand-author the blobs and all expected hunks without using the planner."""
    header = f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
    before, after = [], []
    hunks = {}
    for index in range(1, count + 1):
        start = len(before) + 1
        leading = [f"# {index} before {i}\n" for i in range(3)]
        trailing = [f"# {index} after {i}\n" for i in range(4)]
        # Alternating hunks share their text across files or carry a distinct
        # path marker. This catches both mistaken de-duplication and relabeling.
        # JSON escaping makes 16 of these hunks fit a 256 KiB POST, but not
        # 17. The 129-hunk fixture must still exhaust an eight-call allowance.
        value = (
            f'value_{index} = "' + (f"{path}: " if index % 2 == 0 else "") + "é" * 1_290
        )
        old = value + 'a"\n'
        new = value + ('秋"\n' if index == 1 else 'b"\n')
        before.extend([*leading, old, *trailing])
        after.extend([*leading, new, *trailing])
        # The seventh unchanged line between edits forces separate 3-context hunks.
        text = "".join(
            [
                f"@@ -{start},7 +{start},7 @@\n",
                *(" " + line for line in leading),
                "-" + old,
                "+" + new,
                *(" " + line for line in trailing[:3]),
            ]
        )
        digest = canonical_sha256(
            {
                "path": path,
                "index": index,
                "old_start": start,
                "old_count": 7,
                "new_start": start,
                "new_count": 7,
                "text": text,
            }
        )
        hunks[f"{path}#h{index}:{start},7+{start},7:{digest[:16]}"] = text

    # The two extra UTF-8 bytes in the first edit put the blobs at 512 KiB ± 1.
    base, head = "".join(before).encode(), "".join(after).encode()
    base_size = 512 * 1024 - 1
    padding = b"#" * (base_size - len(base) - 1) + b"\n"
    base_blob = state.store_blob(base + padding)
    head_blob = state.store_blob(head + padding)
    return header, hunks, base_blob, head_blob


def _large_diff_pr(
    state: _SimulatedGitHubState, number: int, files: dict[str, int]
) -> tuple[dict[str, Any], dict[str, str], dict[str, str]]:
    headers, hunks, patches = {}, {}, []
    directories: dict[str, list[tuple[str, str, str]]] = {}
    for i in range(64):
        directory = f"dir-{i:02}"
        sha = state.store_blob(directory.encode())
        directories[directory] = [("note", sha, sha)]
    for path, count in files.items():
        header, file_hunks, base_blob, head_blob = _large_file_fixture(
            state, path, count
        )
        headers[path] = header
        hunks.update(file_hunks)
        directory, name = path.rsplit("/", 1)
        directories.setdefault(directory, []).append((name, base_blob, head_blob))
        patches.append(header + "".join(file_hunks.values()))

    pr = state.ensure_pr(number, diff="".join(patches))
    pr.update(
        compare_json_oversized=True,
        user={"type": "User", "login": "octocat", "id": 100},
        threads=[],
    )

    def file_entry(name, sha):
        return {"path": name, "type": "blob", "mode": "100644", "sha": sha}

    # The base tree is truncated. Put all changed files after 64 unchanged
    # directories. The head's recursive listing fits in one read.
    dirs, head_entries = [], []
    for i, (directory, entries) in enumerate(directories.items(), 1):
        tree_sha = f"{i:040x}"
        dirs.append(
            {"path": directory, "type": "tree", "mode": "040000", "sha": tree_sha}
        )
        state.trees[(tree_sha, False)] = {
            "truncated": False,
            "tree": [file_entry(name, old_sha) for name, old_sha, _ in entries],
        }
        head_entries.extend(
            file_entry(f"{directory}/{name}", new_sha) for name, _, new_sha in entries
        )
    state.trees[(BASE_SHA, True)] = {"truncated": True, "tree": []}
    state.trees[(BASE_SHA, False)] = {"truncated": False, "tree": dirs}
    state.trees[(HEAD_SHA, True)] = {"truncated": False, "tree": head_entries}
    return pr, headers, hunks


class CrashHookTests(unittest.TestCase):
    def test_finished_runner_does_not_prevent_coordinator_crash(self) -> None:
        with (
            subprocess.Popen([sys.executable, "-c", "pass"]) as runner,
            subprocess.Popen(
                [sys.executable, "-c", "input()"],
                stdin=subprocess.PIPE,
                text=True,
            ) as coordinator,
        ):
            self.assertEqual(runner.wait(timeout=5), 0)
            _CrashHook(
                "GET", "/fixture", runner, coordinator=coordinator
            ).kill_children()
            self.assertEqual(coordinator.wait(timeout=5), -signal.SIGKILL)
            self.assertEqual(runner.returncode, 0)


class InstalledFindingEquivalenceQualificationTests(unittest.TestCase):
    def test_wheel_runner_loads_checkout_fixtures_from_an_unrelated_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            venv, _, _ = _build_offline_venv_and_install(root)
            cwd = root / "unrelated"
            cwd.mkdir()
            for name in ("tests", "review_sensei", "review_sensei_github"):
                # An ambient import would select the wrong harness or product.
                (cwd / f"{name}.py").write_text(
                    "raise AssertionError('ambient import')"
                )
            result = subprocess.run(
                [
                    str(venv / "bin/python"),
                    "-I",
                    str(ROOT / "scripts/qualify_v6_finding_equivalence.py"),
                    "-v",
                ],
                cwd=cwd,
                env={**os.environ, "PYTHONPATH": str(cwd)},
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for backend in ("Ollama", "SystemOne"):
                self.assertIn(f"{backend}FindingEquivalenceTests.test_", result.stderr)

            # The ordinary test file also runs cases outside the wheel qualifier.
            # -E excludes PYTHONPATH while preserving normal script imports.
            selected = "test_unsupported_file_preserves_published_blocker"
            ordinary = subprocess.run(
                [
                    str(venv / "bin/python"),
                    "-E",
                    str(ROOT / "tests/github/test_v6_prior_disposition_delivery.py"),
                    "-v",
                    "-k",
                    selected,
                ],
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(ordinary.returncode, 0, ordinary.stderr)
            self.assertIn(f"PriorDispositionDeliveryTests.{selected}", ordinary.stderr)
            self.assertIn("Ran 1 test ", ordinary.stderr)


class V6OneWriterWorkerQualificationTests(unittest.TestCase):
    """End-to-end acceptance checks for ReviewSensei v6 coordinator + wheel runner."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="v6-worker-qual-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp_path = Path(self._tmp.name)
        self.venv_dir, self.cli_bin, self.provenance = _build_offline_venv_and_install(
            self.tmp_path
        )
        self.venv_python = self.venv_dir / "bin" / "python"
        self.workflow_sha = str(self.provenance["workflow_commit_sha"])
        self.workflow_ref = _workflow_ref_for_sha(self.workflow_sha)

        self.ca_pem, self.cert_pem, self.key_pem = _generate_tls_materials(
            self.tmp_path
        )
        self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ssl_ctx.load_verify_locations(cafile=str(self.ca_pem))

        self.oidc_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.app_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.app_key_pem = self.app_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")

        self.gh_state = _SimulatedGitHubState(
            oidc_key=self.oidc_key,
            app_key=self.app_key,
            workflow_sha=self.workflow_sha,
        )
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        server_ctx.load_cert_chain(
            certfile=str(self.cert_pem), keyfile=str(self.key_pem)
        )
        self.gh_server = _QuietThreadingHTTPServer(
            ("127.0.0.1", 0), _make_github_handler(self.gh_state)
        )
        self.gh_server.socket = server_ctx.wrap_socket(
            self.gh_server.socket, server_side=True
        )
        self.gh_port = int(self.gh_server.server_address[1])
        self.gh_thread = threading.Thread(
            target=self.gh_server.serve_forever, daemon=True
        )
        self.gh_thread.start()
        self.addCleanup(self._stop_gh_server)

        self.worker_log = self.tmp_path / "worker.log"

    @cached_property
    def worker_url(self) -> str:
        return self._start_bridge()

    def _start_bridge(self, slot_databases: dict[str, Path] | None = None) -> str:
        bridge_cfg = self.tmp_path / "bridge-config.json"
        bridge_cfg.write_text(
            json.dumps(
                {
                    "certPath": str(self.cert_pem),
                    "keyPath": str(self.key_pem),
                    "logPath": str(self.worker_log),
                    "githubPort": self.gh_port,
                    "slotDatabases": {
                        key: str(path) for key, path in (slot_databases or {}).items()
                    },
                    "env": {
                        "GITHUB_APP_ID": str(APP_ID),
                        "GITHUB_APP_PRIVATE_KEY": self.app_key_pem,
                        "REVIEWSENSEI_SIGNING_KEY": SIGNING_KEY,
                        "V6_PILOT_REPOSITORIES": REPO_FULL,
                        "V6_PILOT_WORKFLOW_REF": self.workflow_ref,
                    },
                }
            ),
            encoding="utf-8",
        )
        bridge_env = {
            **os.environ,
            "NODE_EXTRA_CA_CERTS": str(self.ca_pem),
        }
        self.bridge_proc = subprocess.Popen(
            ["node", "--experimental-sqlite", str(BRIDGE_PATH), str(bridge_cfg)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=bridge_env,
        )
        self.addCleanup(self._stop_bridge_proc, self.bridge_proc)
        assert self.bridge_proc.stdout is not None
        ready_line = self.bridge_proc.stdout.readline()
        if not ready_line:
            stderr_text = (
                self.bridge_proc.stderr.read() if self.bridge_proc.stderr else ""
            )
            raise RuntimeError(f"worker bridge failed to start: {stderr_text}")
        port = int(json.loads(ready_line)["port"])
        return f"https://127.0.0.1:{port}"

    def _stop_gh_server(self) -> None:
        self.gh_server.shutdown()
        self.gh_server.server_close()
        self.gh_thread.join(timeout=5)

    @staticmethod
    def _stop_bridge_proc(proc: subprocess.Popen[str]) -> None:
        if proc.poll() is None:
            if proc.stdin is not None and not proc.stdin.closed:
                proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                stream.close()

    def _post_worker(
        self, route: str, payload: dict[str, Any]
    ) -> tuple[int, str, dict[str, Any]]:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.worker_url}{route}",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=15) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, raw, json.loads(raw)
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read().decode("utf-8")
            finally:
                exc.close()
            return exc.code, raw, json.loads(raw)

    def _runner_env(
        self,
        *,
        run_id: int,
        pr_number: int = 42,
        run_attempt: int = 1,
        repository: str = REPO_FULL,
        repository_id: int = REPO_ID,
        workflow_sha: str | None = None,
        job_workflow_ref: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> dict[str, str]:
        effective_workflow_sha = (
            workflow_sha if workflow_sha is not None else self.workflow_sha
        )
        effective_job_workflow_ref = (
            job_workflow_ref
            if job_workflow_ref is not None
            else _workflow_ref_for_sha(effective_workflow_sha)
        )
        env = {
            "PATH": f"{self.venv_dir / 'bin'}:{os.environ.get('PATH', '')}",
            "SSL_CERT_FILE": str(self.ca_pem),
            "GITHUB_TOKEN": WF_READ_TOKEN,
            "GITHUB_API_URL": f"https://127.0.0.1:{self.gh_port}",
            "ACTIONS_ID_TOKEN_REQUEST_URL": f"https://127.0.0.1:{self.gh_port}/oidc/token",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": (
                f"{OIDC_REQUEST_PREFIX}run_id={run_id},run_attempt={run_attempt},"
                f"pr_number={pr_number},"
                f"repository={repository},repository_id={repository_id},"
                f"workflow_sha={effective_workflow_sha},"
                f"job_workflow_ref={effective_job_workflow_ref}"
            ),
            "GITHUB_RUN_ID": str(run_id),
            "GITHUB_RUN_ATTEMPT": str(run_attempt),
            "REVIEW_SENSEI_WORKFLOW_SHA": effective_workflow_sha,
        }
        if extra_env:
            env.update(extra_env)
        return env

    def _runner_argv(
        self,
        *,
        pr_number: int,
        operation_id: str | None,
        run_id: int,
        run_attempt: int = 1,
        head_sha: str = HEAD_SHA,
        workflow_sha: str | None = None,
        outcome_path: Path,
        step_summary_path: Path,
        initial_findings_path: Path | None = None,
        analyze_fresh_pr: bool = False,
        policy_root: Path | None = None,
        expected_bot_login: str | None = BOT_LOGIN,
    ) -> list[str]:
        effective_workflow_sha = (
            workflow_sha if workflow_sha is not None else self.workflow_sha
        )
        argv = [
            str(self.cli_bin),
            "v6-run",
            "--repository",
            REPO_FULL,
            "--repository-id",
            str(REPO_ID),
            "--pull-request",
            str(pr_number),
            "--head-sha",
            head_sha,
            "--coordinator-url",
            self.worker_url,
            "--github-api-url",
            f"https://127.0.0.1:{self.gh_port}",
            "--run-id",
            str(run_id),
            "--run-attempt",
            str(run_attempt),
            "--workflow-sha",
            effective_workflow_sha,
            "--outcome",
            str(outcome_path),
            "--step-summary-path",
            str(step_summary_path),
        ]
        if expected_bot_login is not None:
            argv.extend(["--expected-bot-login", expected_bot_login])
        if operation_id is not None:
            argv.extend(["--operation-id", operation_id])
        if initial_findings_path is not None:
            argv.extend(["--initial-findings-json", str(initial_findings_path)])
        if analyze_fresh_pr:
            argv.append("--analyze-fresh-pr")
        else:
            # Supplied findings and their cold replays need the same explicit
            # route for the configuration digest, even without inference.
            argv.extend(["--provider", "local-ollama", "--model", "fixture-review"])
        if policy_root is not None:
            argv.extend(["--policy-root", str(policy_root)])
        return argv

    def _start_mock_provider(self) -> tuple[_MockOpenAIProviderState, int]:
        provider_state = _MockOpenAIProviderState()
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        server_ctx.load_cert_chain(
            certfile=str(self.cert_pem), keyfile=str(self.key_pem)
        )
        server = _QuietThreadingHTTPServer(
            ("127.0.0.1", 0), _make_openai_provider_handler(provider_state)
        )
        server.socket = server_ctx.wrap_socket(server.socket, server_side=True)
        port = int(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def _cleanup() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(_cleanup)
        return provider_state, port

    def _write_trusted_policy(
        self,
        name: str,
        provider_port: int,
        *,
        writes: bool = True,
        automatic_reviews: bool = True,
        max_provider_calls: int | None = None,
    ) -> Path:
        policy_dir = self.tmp_path / name
        policy_dir.mkdir(parents=True, exist_ok=True)
        policy_file = policy_dir / ".reviewsensei.yml"
        policy_file.write_text(
            "schema: 1\n"
            "github:\n"
            f"  writes: {'true' if writes else 'false'}\n"
            f"  automatic_reviews: {'true' if automatic_reviews else 'false'}\n"
            "inference:\n"
            "  backend: openai-compatible\n"
            "  model: gpt-4o-mini\n"
            "advanced:\n"
            "  endpoint:\n"
            f"    base_url: https://127.0.0.1:{provider_port}/v1\n"
            "    allow_custom_endpoint: true\n"
            "    credential_env: OPENAI_COMPATIBLE_API_KEY\n"
            + (
                f"  resources:\n    max_provider_calls: {max_provider_calls}\n"
                if max_provider_calls is not None
                else ""
            ),
            encoding="utf-8",
        )
        return policy_dir

    def _assert_no_secret_leaks(self, *paths_or_texts: Path | str) -> None:
        forbidden = [
            WF_READ_TOKEN,
            SIGNING_KEY,
            PROVIDER_API_KEY,
            "-----BEGIN PRIVATE KEY-----",
            "ghs_",
            "ghp_",
        ]
        with self.gh_state.lock:
            forbidden.extend(self.gh_state.minted_tokens_history)
        for item in paths_or_texts:
            if isinstance(item, Path):
                if not item.exists():
                    continue
                content = item.read_text(encoding="utf-8", errors="replace")
            else:
                content = item
            for needle in forbidden:
                self.assertNotIn(needle, content)
            # No raw OIDC JWTs (eyJ... . eyJ... . sig).
            self.assertIsNone(
                re.search(
                    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+",
                    content,
                )
            )

    def _assert_coordinator_slot_state(
        self,
        *,
        pr_number: int,
        run_id: int,
        expected_state: str,
        run_attempt: int = 1,
    ) -> dict[str, Any]:
        """Verify live coordinator slot state via ``POST /github/v6/lease/status``."""

        status_oidc = self.gh_state.issue_oidc_jwt(
            run_id=str(run_id), run_attempt=run_attempt
        )
        st_code, st_raw, st_body = self._post_worker(
            "/github/v6/lease/status",
            {"oidc_token": status_oidc, "pull_request": pr_number},
        )
        self.assertEqual(st_code, 200, st_raw)
        self.assertEqual(st_body["state"], expected_state, st_raw)
        self._assert_no_secret_leaks(st_raw)
        return st_body

    def test_recover_interrupted_acquire_from_installed_runner(self) -> None:
        slot_dir = self.tmp_path / "crash-slots"
        slot_dir.mkdir()
        slot_databases = {
            build_v6_slot_key(
                host="github.com",
                app_id=APP_ID,
                installation_id=INSTALLATION_ID,
                base_repo_id=REPO_ID,
                pr_number=number,
            ): slot_dir / f"pr-{number}.sqlite"
            for number in (71, 72)
        }
        self.worker_url = self._start_bridge(slot_databases)
        findings = self.tmp_path / "findings.json"
        findings.write_text(
            json.dumps({"findings": [{"body": "Check bounds"}]}), encoding="utf-8"
        )

        def argv(pr: int, run: int, head: str, attempt: int) -> list[str]:
            self.gh_state.set_run_attempt(
                str(run), attempt, status="in_progress", conclusion=None, head_sha=head
            )
            return self._runner_argv(
                pr_number=pr,
                run_id=run,
                run_attempt=attempt,
                head_sha=head,
                operation_id=None,
                initial_findings_path=findings,
                outcome_path=self.tmp_path / f"out-{run}.json",
                step_summary_path=self.tmp_path / f"summary-{run}.md",
            )

        def review(
            pr: int, run: int, head: str, *, attempt: int = 1
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                argv(pr, run, head, attempt),
                env=self._runner_env(run_id=run, run_attempt=attempt),
                cwd=self.tmp_path,
                capture_output=True,
                text=True,
                timeout=30,
            )

        def crash(
            pr: int,
            run: int,
            head: str,
            state: str,
            method: str,
            path: str,
            body_contains: str | None = None,
        ) -> dict[str, Any]:
            args = argv(pr, run, head, 1)
            with self.gh_state.lock:
                proc = subprocess.Popen(
                    args,
                    env=self._runner_env(run_id=run),
                    cwd=self.tmp_path,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                hook = _CrashHook(
                    method,
                    path,
                    proc,
                    body_contains=body_contains,
                    coordinator=self.bridge_proc,
                )
                self.gh_state.crash_hook = hook
            try:
                self.assertEqual(proc.wait(timeout=30), -signal.SIGKILL)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
            self.assertTrue(hook.triggered)
            self.assertEqual(self.bridge_proc.wait(timeout=5), -signal.SIGKILL)
            self.worker_url = self._start_bridge(slot_databases)
            return self._assert_coordinator_slot_state(
                pr_number=pr, run_id=run, expected_state=state
            )

        with self.subTest(state="RESERVED"):
            pr = self.gh_state.ensure_pr(71)
            first = review(71, 710, HEAD_SHA)
            self.assertEqual(first.returncode, 0, first.stderr + first.stdout)
            pr["head_sha"] = HEAD_SHA_B
            slot = crash(
                71,
                711,
                HEAD_SHA_B,
                "RESERVED",
                "GET",
                f"/repos/{REPO_FULL}/actions/runs/711/attempts/1",
            )
            comments = {c["id"]: c for c in pr["comments"]}
            self.assertIn(slot["owner_comment_id"], comments)
            (predecessor,) = extract_v6_record_markers(
                comments[slot["owner_comment_id"]]["body"]
            )
            self.assertIsInstance(predecessor, OwnerMarkerRecord)
            self.assertEqual(
                slot["owner_record_sha256"],
                canonical_sha256(record_to_dict(predecessor)),
            )
            self.assertEqual(self.gh_state.runner_mint_count, 1)
            contender = review(71, 712, HEAD_SHA_B)
            self.assertEqual(
                json.loads(contender.stdout)["diagnostic"], "v6_lease_reserved"
            )
            self.assertEqual(self.gh_state.runner_mint_count, 1)
            self.gh_state.set_run_attempt(
                "711",
                1,
                status="completed",
                conclusion="cancelled",
                head_sha=HEAD_SHA_B,
            )
            obsolete = review(71, 713, HEAD_SHA)
            self.assertEqual(
                json.loads(obsolete.stdout)["diagnostic"], "v6_lease_head_changed"
            )
            # Failed preflight must preserve the predecessor anchor and the staleness clock.
            self.assertEqual(
                self._assert_coordinator_slot_state(
                    pr_number=71, run_id=713, expected_state="RESERVED"
                ),
                slot,
            )
            self.assertEqual(self.gh_state.runner_mint_count, 1)
            self.gh_state.refuse_writer_mint = True
            refused = review(71, 714, HEAD_SHA_B)
            self.gh_state.refuse_writer_mint = False
            self.assertEqual(refused.returncode, 1, refused.stderr + refused.stdout)
            self.assertEqual(self.gh_state.runner_mint_attempt_count, 2)
            self.assertEqual(
                json.loads(refused.stdout)["diagnostic"], "v6_lease_unauthorized_tuple"
            )
            # Read the replacement's fence before the next acquire can recover
            # it from the owner comment. The interrupted run never owned head B.
            db_path = slot_databases[slot["slot_key"]]
            with closing(
                sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)
            ) as db:
                row = db.execute(
                    "SELECT generation, lease_epoch, owner_comment_id, "
                    "owner_record_sha256, unissued_predecessor FROM v6_pr_slot "
                    "WHERE slot_key = ? AND state = 'IDLE'",
                    (slot["slot_key"],),
                ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(
                row[:4], (2, 3, slot["owner_comment_id"], slot["owner_record_sha256"])
            )
            self.assertIsInstance(row[4], str)
            self.assertEqual(
                json.loads(row[4]),
                {
                    "reservation_epoch": 3,
                    "lease_epoch": predecessor.lease_epoch,
                    "head_sha": predecessor.pr_head_sha,
                },
            )
            self.assertEqual(self.gh_state.runner_mint_count, 1)
            resumed = review(71, 711, HEAD_SHA_B, attempt=2)
            self.assertEqual(resumed.returncode, 0, resumed.stderr + resumed.stdout)
            self.assertTrue(json.loads(resumed.stdout)["lease_released"])
            self.assertEqual(self.gh_state.runner_mint_count, 2)
            self.assertEqual(
                [r["commit_id"] for r in pr["reviews"]], [HEAD_SHA, HEAD_SHA_B]
            )
            owners = [
                record
                for comment in pr["comments"]
                for record in extract_v6_record_markers(comment["body"])
                if isinstance(record, OwnerMarkerRecord)
            ]
            self.assertEqual(
                [(rec.generation, rec.lease_epoch) for rec in owners], [(1, 1), (2, 4)]
            )
            self.assertEqual(owners[-1].generation, slot["generation"])
            self.assertNotEqual(owners[-1].reservation_id, slot["reservation_id"])
            self._assert_coordinator_slot_state(
                pr_number=71, run_id=711, run_attempt=2, expected_state="IDLE"
            )

        with self.subTest(state="MINTING"):
            pr = self.gh_state.ensure_pr(72)
            prior_mints = self.gh_state.runner_mint_count
            slot = crash(
                72,
                721,
                HEAD_SHA,
                "MINTING",
                "POST",
                f"/app/installations/{INSTALLATION_ID}/access_tokens",
                body_contains='"write"',
            )
            self.assertEqual(self.gh_state.runner_mint_count, prior_mints + 1)
            self.assertIsNone(slot["owner_comment_id"])
            self.assertIsNone(slot["owner_record_sha256"])
            prior_token = self.gh_state.runner_write_tokens[-1]
            self.gh_state.set_run_attempt(
                "721", 1, status="completed", conclusion="cancelled"
            )
            pr["head_sha"] = HEAD_SHA_B
            fresh = review(72, 722, HEAD_SHA_B)
            self.assertEqual(
                json.loads(fresh.stdout)["diagnostic"], "v6_lease_reserved"
            )
            self._assert_coordinator_slot_state(
                pr_number=72, run_id=722, expected_state="MINTING"
            )

            # Age only the persisted call marker. The provider still accepts the
            # unobserved token, and the Worker never saw its value or expiry.
            db_path = slot_databases[slot["slot_key"]]
            with closing(
                sqlite3.connect(f"{db_path.as_uri()}?mode=rw", uri=True)
            ) as db:
                updated = db.execute(
                    "UPDATE v6_pr_slot SET updated_at_ms = updated_at_ms - 60000 "
                    "WHERE slot_key = ? AND state = 'MINTING' AND reservation_id = ?",
                    (slot["slot_key"], slot["reservation_id"]),
                )
                self.assertEqual(updated.rowcount, 1)
                db.commit()
            stale = review(72, 722, HEAD_SHA_B, attempt=2)
            report = json.loads(stale.stdout)
            self.assertEqual(report["diagnostic"], "v6_lease_mint_uncertain")
            self.assertEqual(report["coordinator_state"], "RECONCILING")
            again = review(72, 723, HEAD_SHA_B)
            self.assertEqual(again.returncode, 1, again.stderr + again.stdout)
            held = self._assert_coordinator_slot_state(
                pr_number=72, run_id=723, expected_state="RECONCILING"
            )
            self.assertFalse(held["token_cleared"])
            self.assertIsNone(held["token_expires_at_ms"])
            self.assertFalse(self.gh_state.active_tokens[prior_token]["revoked"])
            self.assertEqual(self.gh_state.runner_mint_count, prior_mints + 1)
            self.assertEqual((pr["reviews"], pr["comments"]), ([], []))

        with self.subTest(bridge="default storage"):
            self._stop_bridge_proc(self.bridge_proc)
            self.worker_url = self._start_bridge()
            slot = self._assert_coordinator_slot_state(
                pr_number=71, run_id=711, run_attempt=2, expected_state="IDLE"
            )
            self.assertEqual(slot["generation"], 0)

    def test_integrated_worker_and_wheel_runner_acceptance_scenarios(self) -> None:
        # 0. Verify provenance hashes and installed packages inside venv (never repo checkout).
        provenance = self.provenance
        self.assertRegex(provenance["workflow_commit_sha"], r"^[0-9a-f]{40}$")
        self.assertEqual(provenance["workflow_commit_sha"], self.workflow_sha)
        self.assertEqual(self.workflow_ref, _workflow_ref_for_sha(self.workflow_sha))
        self.assertRegex(provenance["trusted_policy_revision"], r"^[0-9a-f]{40}$")
        self.assertRegex(provenance["worker_source_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(len(provenance["wheel_sha256s"]), 2)
        wheel_names = sorted(provenance["wheel_sha256s"])
        self.assertTrue(
            any(
                name.startswith("review_sensei-") and name.endswith(".whl")
                for name in wheel_names
            ),
            wheel_names,
        )
        self.assertTrue(
            any(
                name.startswith("review_sensei_github-") and name.endswith(".whl")
                for name in wheel_names
            ),
            wheel_names,
        )
        for whl_sha in provenance["wheel_sha256s"].values():
            self.assertRegex(whl_sha, r"^[0-9a-f]{64}$")
        _verify_install_provenance(
            expected_commit_sha=self.workflow_sha,
            wheel_dir=Path(provenance["wheel_dir"]),
            stdout_text=str(provenance["install_stdout"]),
            step_summary_path=Path(provenance["install_step_summary_path"]),
        )

        pkg_paths = subprocess.run(
            [
                str(self.venv_python),
                "-c",
                (
                    "import json, review_sensei, review_sensei_github; "
                    "print(json.dumps([review_sensei.__file__, review_sensei_github.__file__]))"
                ),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=str(self.tmp_path),
        )
        for pkg_file in json.loads(pkg_paths.stdout):
            self.assertTrue(
                Path(pkg_file).resolve().is_relative_to(self.venv_dir.resolve()),
                pkg_file,
            )

        # =====================================================================
        # Scenario 1: Clean --help, unauthorized OIDC refusal, authorized acquire + zero leaks
        # =====================================================================
        help_cwd = self.tmp_path / "help-cwd"
        help_cwd.mkdir()
        scrubbed_env = {"PATH": f"{self.venv_dir / 'bin'}:/usr/bin:/bin"}
        with self.gh_state.lock:
            req_before_help = len(self.gh_state.requests_log)
        help_proc = subprocess.run(
            [str(self.cli_bin), "v6-pilot-run", "--help"],
            cwd=str(help_cwd),
            env=scrubbed_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertIn("--initial-findings-json", help_proc.stdout)
        with self.gh_state.lock:
            self.assertEqual(len(self.gh_state.requests_log), req_before_help)

        bad_oidc = self.gh_state.issue_oidc_jwt(
            run_id="900",
            run_attempt=1,
            workflow_sha="f" * 40,
            job_workflow_ref=f"{REPO_FULL}/.github/workflows/untrusted.yml@{'f' * 40}",
        )
        unauth_status, unauth_raw, unauth_body = self._post_worker(
            "/github/v6/lease/acquire",
            {
                "oidc_token": bad_oidc,
                "pull_request": 41,
                "head_sha": HEAD_SHA,
                "capabilities": ["review_publish"],
            },
        )
        self.assertEqual(unauth_status, 403)
        self.assertEqual(
            unauth_body["diagnostic"]["code"], "v6_lease_unauthorized_tuple"
        )
        self._assert_no_secret_leaks(unauth_raw, self.worker_log)

        findings_file = self.tmp_path / "findings-pr41.json"
        findings_file.write_text(
            json.dumps(
                {
                    "findings": [
                        {
                            "path": "src/example.py",
                            "line": 12,
                            "body": "Check boundary condition.",
                        }
                    ],
                    "required_evidence_digests": [],
                }
            ),
            encoding="utf-8",
        )
        self.gh_state.ensure_pr(41)
        self.gh_state.set_run_attempt("901", 1, status="in_progress", conclusion=None)
        out_41 = self.tmp_path / "outcome-41.json"
        sum_41 = self.tmp_path / "summary-41.md"
        cwd_41 = self.tmp_path / "cwd-41"
        cwd_41.mkdir()
        res_41 = subprocess.run(
            self._runner_argv(
                pr_number=41,
                operation_id="op-accept-pr41",
                run_id=901,
                outcome_path=out_41,
                step_summary_path=sum_41,
                initial_findings_path=findings_file,
            ),
            cwd=str(cwd_41),
            env=self._runner_env(run_id=901),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res_41.returncode, 0, res_41.stderr + res_41.stdout)
        parsed_41 = json.loads(out_41.read_text(encoding="utf-8"))
        self.assertEqual(parsed_41["status"], "completed")
        self.assertEqual(parsed_41["coordinator_state"], "IDLE")
        self.assertTrue(parsed_41["lease_released"])
        self.assertEqual(parsed_41["model_calls_started"], 1)
        self.assertEqual(len(self.gh_state.prs[41]["reviews"]), 1)
        # Ensure real ghs_ token was minted and then revoked on clean release.
        self.assertEqual(len(self.gh_state.revoked_tokens), 1)
        # Verify status route body reports slot back to IDLE and never echoes tokens.
        status_oidc = self.gh_state.issue_oidc_jwt(run_id="901", run_attempt=1)
        st_code, st_raw, st_body = self._post_worker(
            "/github/v6/lease/status",
            {"oidc_token": status_oidc, "pull_request": 41},
        )
        self.assertEqual(st_code, 200, st_raw)
        self.assertEqual(st_body["state"], "IDLE", st_raw)
        self.assertEqual(st_body["generation"], 1)
        self._assert_no_secret_leaks(
            self.worker_log,
            st_raw,
            res_41.stdout,
            res_41.stderr,
            out_41,
            sum_41,
        )

        # A second default bridge in the same directory starts with an empty slot.
        self._stop_bridge_proc(self.bridge_proc)
        self.worker_url = self._start_bridge()
        empty_slot = self._assert_coordinator_slot_state(
            pr_number=41, run_id=901, expected_state="IDLE"
        )
        self.assertEqual(empty_slot["generation"], 0)

        # =====================================================================
        # Scenario 2: Fresh PR #42 -> SIGKILL after review #1 before receipt -> cold successor adopts once
        # =====================================================================
        self.gh_state.ensure_pr(42)
        self.gh_state.set_run_attempt("1001", 1, status="in_progress", conclusion=None)
        findings_42 = self.tmp_path / "findings-pr42.json"
        findings_42.write_text(
            json.dumps(
                {
                    "findings": [
                        {
                            "path": "src/service.py",
                            "line": 27,
                            "body": "Ensure idempotent state update.",
                        }
                    ],
                    "required_evidence_digests": [],
                }
            ),
            encoding="utf-8",
        )
        out_42_r1 = self.tmp_path / "outcome-42-r1.json"
        sum_42_r1 = self.tmp_path / "summary-42-r1.md"
        cwd_42_r1 = self.tmp_path / "cwd-42-r1"
        cwd_42_r1.mkdir()

        proc_42_r1 = subprocess.Popen(
            self._runner_argv(
                pr_number=42,
                operation_id="op-accept-pr42",
                run_id=1001,
                outcome_path=out_42_r1,
                step_summary_path=sum_42_r1,
                initial_findings_path=findings_42,
            ),
            cwd=str(cwd_42_r1),
            env=self._runner_env(run_id=1001),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        with self.gh_state.lock:
            self.gh_state.crash_hook = _CrashHook(
                method="POST",
                path=f"/repos/{REPO_FULL}/issues/42/comments",
                body_contains="reviewsensei:v6:receipt:v1",
                runner=proc_42_r1,
            )
        rc_42_r1 = proc_42_r1.wait(timeout=30)
        stdout_42_r1 = ""
        stderr_42_r1 = ""
        if proc_42_r1.stdout is not None:
            stdout_42_r1 = proc_42_r1.stdout.read()
            proc_42_r1.stdout.close()
        if proc_42_r1.stderr is not None:
            stderr_42_r1 = proc_42_r1.stderr.read()
            proc_42_r1.stderr.close()
        self.assertEqual(rc_42_r1, -signal.SIGKILL)
        self.assertTrue(self.gh_state.crash_hook.triggered)

        # Mark Run 1 terminal failure and verify slot is still ACTIVE (Gen 1), 1 review, 0 receipts.
        self.gh_state.set_run_attempt(
            "1001", 1, status="completed", conclusion="failure"
        )
        oidc_1002 = self.gh_state.issue_oidc_jwt(run_id="1002", run_attempt=1)
        st42_code, _, st42_body = self._post_worker(
            "/github/v6/lease/status",
            {"oidc_token": oidc_1002, "pull_request": 42},
        )
        self.assertEqual(st42_code, 200)
        self.assertEqual(st42_body["state"], "ACTIVE")
        self.assertEqual(st42_body["generation"], 1)
        with self.gh_state.lock:
            pr42_reviews = list(self.gh_state.prs[42]["reviews"])
            pr42_comments = list(self.gh_state.prs[42]["comments"])
            gen1_token_42 = self.gh_state.runner_write_tokens[-1]
        self.assertEqual(len(pr42_reviews), 1)
        pr42_records = [
            rec
            for c in pr42_comments
            for rec in extract_v6_record_markers(c["body"], strict=True)
        ]
        self.assertTrue(
            any(isinstance(r, UnresolvedResultRecord) for r in pr42_records)
        )
        self.assertTrue(any(isinstance(r, WriteIntentRecord) for r in pr42_records))
        self.assertFalse(
            any(isinstance(r, CompletionReceiptRecord) for r in pr42_records)
        )

        # Run 2: cold successor, clean cwd, NO local state, poisoned findings path (proves zero reads).
        poisoned_findings_42 = self.tmp_path / "poisoned-findings-42.json"
        poisoned_findings_42.write_text(
            "{NOT_VALID_JSON_MUST_NOT_READ", encoding="utf-8"
        )
        self.gh_state.set_run_attempt("1002", 1, status="in_progress", conclusion=None)
        out_42_r2 = self.tmp_path / "outcome-42-r2.json"
        sum_42_r2 = self.tmp_path / "summary-42-r2.md"
        cwd_42_r2 = self.tmp_path / "cwd-42-r2"
        cwd_42_r2.mkdir()
        res_42_r2 = subprocess.run(
            self._runner_argv(
                pr_number=42,
                operation_id="op-accept-pr42",
                run_id=1002,
                outcome_path=out_42_r2,
                step_summary_path=sum_42_r2,
                initial_findings_path=poisoned_findings_42,
            ),
            cwd=str(cwd_42_r2),
            env=self._runner_env(run_id=1002),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res_42_r2.returncode, 0, res_42_r2.stderr + res_42_r2.stdout)
        parsed_42_r2 = json.loads(out_42_r2.read_text(encoding="utf-8"))
        self.assertEqual(parsed_42_r2["status"], "completed")
        self.assertEqual(parsed_42_r2["coordinator_state"], "IDLE")
        self.assertTrue(parsed_42_r2["lease_released"])
        self.assertEqual(parsed_42_r2["generation"], 2)
        self.assertEqual(parsed_42_r2["model_calls_started"], 0)
        self.assertTrue(parsed_42_r2["reconciled_from_existing_effect"])
        self._assert_coordinator_slot_state(
            pr_number=42, run_id=1002, expected_state="IDLE"
        )
        # Gen 1 token was revoked via DELETE (204) and returns 401 if used against GitHub.
        self.assertIn(gen1_token_42, self.gh_state.revoked_tokens)
        req_revoked = urllib.request.Request(
            f"https://127.0.0.1:{self.gh_port}/repos/{REPO_FULL}/pulls/42",
            headers={"Authorization": f"Bearer {gen1_token_42}"},
            method="GET",
        )
        with self.assertRaises(urllib.error.HTTPError) as rev_err:
            urllib.request.urlopen(req_revoked, context=self.ssl_ctx, timeout=5)
        self.assertEqual(rev_err.exception.code, 401)
        rev_err.exception.close()
        # Strictly 1 review total and 1 receipt for op-accept-pr42.
        self.assertEqual(len(self.gh_state.prs[42]["reviews"]), 1)
        pr42_receipts = [
            rec
            for c in self.gh_state.prs[42]["comments"]
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, CompletionReceiptRecord)
            and rec.operation_id == "op-accept-pr42"
        ]
        self.assertEqual(len(pr42_receipts), 1)
        self._assert_no_secret_leaks(
            self.worker_log,
            stdout_42_r1,
            stderr_42_r1,
            out_42_r1,
            sum_42_r1,
            res_42_r2.stdout,
            res_42_r2.stderr,
            out_42_r2,
            sum_42_r2,
        )

        # =====================================================================
        # Scenario 3: Fresh PR #43 -> SIGKILL on POST /pulls/43/reviews -> HOLD ->
        # resolve-hold(reconciled_clean) returns RECONCILING -> acquire 409 ->
        # Run 3 returns HOLD with 0 new tokens, 0 reviews, 0 model calls
        # =====================================================================
        self.gh_state.ensure_pr(43)
        self.gh_state.set_run_attempt("2001", 1, status="in_progress", conclusion=None)
        findings_43 = self.tmp_path / "findings-pr43.json"
        findings_43.write_text(
            json.dumps(
                {
                    "findings": [
                        {
                            "path": "src/handler.py",
                            "line": 9,
                            "body": "Validate input bounds.",
                        }
                    ],
                    "required_evidence_digests": [],
                }
            ),
            encoding="utf-8",
        )
        out_43_r1 = self.tmp_path / "outcome-43-r1.json"
        sum_43_r1 = self.tmp_path / "summary-43-r1.md"
        cwd_43_r1 = self.tmp_path / "cwd-43-r1"
        cwd_43_r1.mkdir()

        proc_43_r1 = subprocess.Popen(
            self._runner_argv(
                pr_number=43,
                operation_id="op-accept-pr43",
                run_id=2001,
                outcome_path=out_43_r1,
                step_summary_path=sum_43_r1,
                initial_findings_path=findings_43,
            ),
            cwd=str(cwd_43_r1),
            env=self._runner_env(run_id=2001),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        with self.gh_state.lock:
            self.gh_state.crash_hook = _CrashHook(
                method="POST",
                path=f"/repos/{REPO_FULL}/pulls/43/reviews",
                runner=proc_43_r1,
            )
        rc_43_r1 = proc_43_r1.wait(timeout=30)
        stdout_43_r1 = ""
        stderr_43_r1 = ""
        if proc_43_r1.stdout is not None:
            stdout_43_r1 = proc_43_r1.stdout.read()
            proc_43_r1.stdout.close()
        if proc_43_r1.stderr is not None:
            stderr_43_r1 = proc_43_r1.stderr.read()
            proc_43_r1.stderr.close()
        self.assertEqual(rc_43_r1, -signal.SIGKILL)
        self.assertTrue(self.gh_state.crash_hook.triggered)
        self.assertEqual(len(self.gh_state.prs[43]["reviews"]), 0)

        self.gh_state.set_run_attempt(
            "2001", 1, status="completed", conclusion="failure"
        )
        self.gh_state.set_run_attempt("2002", 1, status="in_progress", conclusion=None)
        with self.gh_state.lock:
            mints_before_43_r2 = self.gh_state.runner_mint_count
            gen1_token_43 = self.gh_state.runner_write_tokens[-1]

        out_43_r2 = self.tmp_path / "outcome-43-r2.json"
        sum_43_r2 = self.tmp_path / "summary-43-r2.md"
        cwd_43_r2 = self.tmp_path / "cwd-43-r2"
        cwd_43_r2.mkdir()
        res_43_r2 = subprocess.run(
            self._runner_argv(
                pr_number=43,
                operation_id="op-accept-pr43",
                run_id=2002,
                outcome_path=out_43_r2,
                step_summary_path=sum_43_r2,
            ),
            cwd=str(cwd_43_r2),
            env=self._runner_env(run_id=2002),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res_43_r2.returncode, 1)
        parsed_43_r2 = json.loads(out_43_r2.read_text(encoding="utf-8"))
        self.assertEqual(parsed_43_r2["status"], "hold")
        self.assertEqual(parsed_43_r2["coordinator_state"], "HOLD")
        self.assertEqual(parsed_43_r2["model_calls_started"], 0)
        self.assertIn(gen1_token_43, self.gh_state.revoked_tokens)
        self.assertEqual(len(self.gh_state.prs[43]["reviews"]), 0)
        self.assertEqual(self.gh_state.runner_mint_count, mints_before_43_r2)

        # Locate PR 43 owner comment & slot_key, post App-authored hold:v1 with resolved_by_record_id.
        pr43_owner_cid: int | None = None
        pr43_slot_key = parsed_43_r2["slot_key"]
        for c in self.gh_state.prs[43]["comments"]:
            for rec in extract_v6_record_markers(c["body"], strict=True):
                if isinstance(rec, OwnerMarkerRecord) and rec.generation == 1:
                    pr43_owner_cid = int(c["id"])
        assert pr43_owner_cid is not None

        hold_rec = DurableHoldRecord(
            record_id="hold:op-accept-pr43:1",
            slot_key=pr43_slot_key,
            generation=1,
            lease_epoch=1,
            operation_id="op-accept-pr43",
            pr_head_sha=HEAD_SHA,
            reason_code="v6_lease_hold",
            missing_evidence=(),
            held_at=_iso_utc(),
            resolved_by_record_id="operator-audit-43",
        )
        hold_comment = self.gh_state.add_app_comment(
            43, format_v6_record_marker(hold_rec)
        )

        # Call real Worker POST /github/v6/lease/resolve-hold with resolution_kind="reconciled_clean".
        oidc_2003 = self.gh_state.issue_oidc_jwt(run_id="2003", run_attempt=1)
        rh_status, rh_raw, rh_body = self._post_worker(
            "/github/v6/lease/resolve-hold",
            {
                "oidc_token": oidc_2003,
                "slot_key": pr43_slot_key,
                "generation": 1,
                "hold_record_comment_id": hold_comment["id"],
                "resolution_kind": "reconciled_clean",
                "anchor_comment_id": pr43_owner_cid,
            },
        )
        self.assertEqual(rh_status, 200, rh_raw)
        self.assertEqual(rh_body["state"], "RECONCILING")

        # Immediate /acquire MUST fail closed with 409 v6_lease_reconciling (0 new tokens).
        acq43_status, acq43_raw, acq43_body = self._post_worker(
            "/github/v6/lease/acquire",
            {
                "oidc_token": oidc_2003,
                "pull_request": 43,
                "head_sha": HEAD_SHA,
                "capabilities": ["review_publish"],
                "operation_id": "op-accept-pr43",
            },
        )
        self.assertEqual(acq43_status, 409, acq43_raw)
        self.assertEqual(acq43_body["diagnostic"]["code"], "v6_lease_reconciling")
        self.assertEqual(self.gh_state.runner_mint_count, mints_before_43_r2)

        # Run 3: cold successor passes through Gate 2 reconciliation back to HOLD with 0 tokens, 0 reviews, 0 model calls.
        self.gh_state.set_run_attempt("2003", 1, status="in_progress", conclusion=None)
        out_43_r3 = self.tmp_path / "outcome-43-r3.json"
        sum_43_r3 = self.tmp_path / "summary-43-r3.md"
        cwd_43_r3 = self.tmp_path / "cwd-43-r3"
        cwd_43_r3.mkdir()
        res_43_r3 = subprocess.run(
            self._runner_argv(
                pr_number=43,
                operation_id="op-accept-pr43",
                run_id=2003,
                outcome_path=out_43_r3,
                step_summary_path=sum_43_r3,
            ),
            cwd=str(cwd_43_r3),
            env=self._runner_env(run_id=2003),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res_43_r3.returncode, 1)
        parsed_43_r3 = json.loads(out_43_r3.read_text(encoding="utf-8"))
        self.assertEqual(parsed_43_r3["status"], "hold")
        self.assertEqual(parsed_43_r3["coordinator_state"], "HOLD")
        self.assertEqual(parsed_43_r3["model_calls_started"], 0)
        self.assertEqual(self.gh_state.runner_mint_count, mints_before_43_r2)
        self.assertEqual(len(self.gh_state.prs[43]["reviews"]), 0)
        self._assert_no_secret_leaks(
            self.worker_log,
            rh_raw,
            acq43_raw,
            stdout_43_r1,
            stderr_43_r1,
            out_43_r1,
            sum_43_r1,
            res_43_r2.stdout,
            res_43_r2.stderr,
            out_43_r2,
            sum_43_r2,
            res_43_r3.stdout,
            res_43_r3.stderr,
            out_43_r3,
            sum_43_r3,
        )

    def test_private_writer_requires_current_run_evidence_at_the_write_boundary(
        self,
    ) -> None:
        self.gh_state.private = True
        provider, port = self._start_mock_provider()
        policy = self._write_trusted_policy("private-policy", port)
        for pr, run, current in [
            (81, 9801, "active"),
            (82, 9802, "stale"),
            (83, 9803, "missing"),
        ]:
            with self.subTest(current=current):
                self.gh_state.ensure_pr(pr)
                self.gh_state.set_run_attempt(
                    str(run), 1, status="in_progress", conclusion=None
                )
                if current == "stale":
                    self.gh_state.set_run_attempt(
                        str(run), 2, status="in_progress", conclusion=None
                    )
                elif current == "missing":
                    # The attempt-specific endpoint identifies its attempt by URL.
                    # The current-run endpoint must independently name its attempt.
                    self.gh_state.run_attempts[(str(run), 1)].pop("run_attempt")
                self.gh_state.private_current_run_readers.clear()
                before_calls = provider.calls
                outcome = self.tmp_path / f"private-{pr}.json"
                event_path = self.tmp_path / f"event-{pr}.json"
                repo = {
                    "full_name": REPO_FULL,
                    "id": REPO_ID,
                    "fork": False,
                    "private": True,
                }
                event_path.write_text(
                    json.dumps(
                        {
                            "action": "opened",
                            "repository": repo,
                            "pull_request": {
                                "number": pr,
                                "head": {"sha": HEAD_SHA, "repo": repo},
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                args = self._runner_argv(
                    pr_number=pr,
                    run_id=run,
                    operation_id=None,
                    outcome_path=outcome,
                    step_summary_path=self.tmp_path / f"private-{pr}.md",
                    analyze_fresh_pr=True,
                    policy_root=policy,
                )
                result = subprocess.run(
                    [*args, "--workflow-event-path", str(event_path)],
                    cwd=self.tmp_path,
                    env=self._runner_env(
                        run_id=run,
                        run_attempt=1,
                        extra_env={
                            "GITHUB_EVENT_NAME": "pull_request",
                            "GITHUB_REPOSITORY": REPO_FULL,
                            "GITHUB_REPOSITORY_ID": str(REPO_ID),
                            "GITHUB_REF": f"refs/pull/{pr}/merge",
                            "OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY,
                            "REVIEWSENSEI_PROVIDER": "openai-compatible",
                            "REVIEWSENSEI_MODEL": "gpt-4o-mini",
                        },
                    ),
                    capture_output=True,
                    text=True,
                    timeout=45,
                )
                report = json.loads(outcome.read_text(encoding="utf-8"))
                self.assertEqual(
                    set(self.gh_state.private_current_run_readers), {"read-only app"}
                )
                reviews = self.gh_state.prs[pr]["reviews"]
                if current == "active":
                    self.assertEqual(result.returncode, 0, report)
                    self.assertEqual(report["status"], "completed")
                    self.assertTrue(report["lease_released"])
                    self.assertEqual(len(reviews), 1)
                    self.assertGreater(provider.calls, before_calls)
                else:
                    self.assertNotEqual(result.returncode, 0, report)
                    self.assertFalse(report["lease_released"])
                    self.assertEqual(reviews, [])
                    self.assertEqual(provider.calls, before_calls)
                    self.assertEqual(report["model_calls_started"], 0)
                    self.assertIn(
                        "v6_lease_unauthorized_tuple", str(report["diagnostic"])
                    )

    def test_installed_workflow_resumes_checkpoint_after_github_reset(self) -> None:
        """Exercise both leases, the installed event route and the PR evidence over TLS."""
        pr, run_id = 68, 9168
        provider, port = self._start_mock_provider()
        policy = self._write_trusted_policy("throttle-policy", port)
        self.gh_state.ensure_pr(pr)
        self.gh_state.set_run_attempt(
            str(run_id), 1, status="in_progress", conclusion=None
        )
        repo = {"id": REPO_ID, "full_name": REPO_FULL, "fork": False}
        event = self.tmp_path / "event.json"
        event.write_text(
            json.dumps(
                {
                    "repository": repo,
                    "action": "synchronize",
                    "pull_request": {
                        "number": pr,
                        "head": {"sha": HEAD_SHA, "repo": repo},
                    },
                }
            )
        )
        send = self.gh_server.RequestHandlerClass._send_json
        admission_throttled = False

        def set_reset(handler, status, payload, *, extra_headers=None):
            nonlocal admission_throttled
            if (
                not admission_throttled
                and handler.command == "GET"
                and handler.path.split("?", 1)[0].endswith(f"/issues/{pr}/comments")
                and self.gh_state.runner_mint_count == 0
            ):
                admission_throttled = True
                return send(
                    handler,
                    429,
                    {"message": "secondary rate limit"},
                    extra_headers={"Retry-After": "5"},
                )
            if (
                status == 201
                and isinstance(payload, dict)
                and "reviewsensei:v6:unresolved:v1" in payload.get("body", "")
            ):
                extra_headers = {
                    "X-RateLimit-Remaining": "10",
                    "X-RateLimit-Reset": str(int(time.time()) + 600),
                }
            return send(handler, status, payload, extra_headers=extra_headers)

        self.gh_server.RequestHandlerClass._send_json = set_reset
        try:
            # Only the wait is virtual. Execute the workflow-built console script in
            # isolated Python with the actual Worker, token revocation and GitHub APIs.
            clock_fixture = textwrap.dedent("""
                import functools, runpy, sys, time
                from unittest.mock import patch
                from review_sensei_github.v6_pilot_runner import run_v6_pilot
                offset = 0.0
                def sleep(seconds):
                    global offset
                    if offset == 0:
                        assert seconds == 5, seconds
                    else:
                        assert offset == 5 and 300 < seconds <= 600, seconds
                    offset += seconds
                sys.argv = sys.argv[1:]
                with patch("review_sensei_github.v6_pilot_runner.run_v6_pilot",
                           functools.partial(run_v6_pilot, clock=lambda: time.time() + offset, sleeper=sleep)):
                    runpy.run_path(sys.argv[0], run_name="__main__")
            """)
            outcome = self.tmp_path / "outcome.json"
            argv = self._runner_argv(
                pr_number=pr,
                run_id=run_id,
                operation_id=None,
                outcome_path=outcome,
                step_summary_path=self.tmp_path / "summary",
                analyze_fresh_pr=True,
                policy_root=policy,
            )
            result = subprocess.run(
                [
                    str(self.venv_python),
                    "-I",
                    "-c",
                    clock_fixture,
                    *argv,
                    "--workflow-event-path",
                    str(event),
                ],
                cwd=self.tmp_path,
                env=self._runner_env(
                    run_id=run_id,
                    extra_env={
                        "GITHUB_EVENT_NAME": "pull_request",
                        "GITHUB_REPOSITORY": REPO_FULL,
                        "GITHUB_REPOSITORY_ID": str(REPO_ID),
                        "GITHUB_REF": f"refs/pull/{pr}/merge",
                        "OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY,
                        "REVIEWSENSEI_PROVIDER": "openai-compatible",
                        "REVIEWSENSEI_MODEL": "gpt-4o-mini",
                    },
                ),
                capture_output=True,
                text=True,
                timeout=90,
            )
        finally:
            self.gh_server.RequestHandlerClass._send_json = send
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue(admission_throttled)
        data = json.loads(outcome.read_text())
        self.assertTrue(data.get("workflow_resume_attempted"), data)
        self.assertEqual(
            (data["status"], data["coordinator_state"]), ("completed", "IDLE"), data
        )
        self.assertEqual(data["model_calls_started"], 1)
        self.assertEqual(provider.calls, 1)
        state = self.gh_state.prs[pr]
        self.assertEqual(len(state["reviews"]), 1)
        records = [
            r for c in state["comments"] for r in extract_v6_record_markers(c["body"])
        ]
        self.assertEqual(
            [r.claimed for r in records if isinstance(r, GitHubThrottleCheckpoint)],
            [False, True],
        )
        review_op = f"v6:{REPO_ID}:{pr}:{HEAD_SHA[:12]}:pr_review_publish"
        check_op = f"v6:{REPO_ID}:{pr}:{HEAD_SHA}:check"
        receipts = [r for r in records if isinstance(r, CompletionReceiptRecord)]
        self.assertEqual(len(receipts), 2)
        self.assertEqual({r.operation_id for r in receipts}, {review_op, check_op})
        intents = [r for r in records if isinstance(r, WriteIntentRecord)]
        self.assertEqual(
            {(i.operation_id, i.effect_kind) for i in intents},
            {(review_op, "pr_review_publish"), (check_op, "check_run")},
        )
        (check_run,) = self.gh_state.check_runs
        self.assertEqual(check_run["head_sha"], HEAD_SHA)
        (check_receipt,) = [r for r in receipts if r.operation_id == check_op]
        self.assertEqual(check_receipt.github_effect_id, check_run["id"])
        self.assertEqual(self.gh_state.runner_mint_count, 2)
        self.assertTrue(
            set(self.gh_state.runner_write_tokens) <= self.gh_state.revoked_tokens
        )

    def test_installed_large_file_resumes_exact_hunks_before_approval(self) -> None:
        self._assert_large_diff_resume(69, {"src/large.py": 48}, pause_after=2)

    def test_installed_multifile_resumes_exact_hunks_before_approval(self) -> None:
        self._assert_multifile_resume(max_provider_calls=16)

    def test_installed_multifile_resume_does_not_refund_provider_calls(self) -> None:
        self._assert_multifile_resume(max_provider_calls=8)

    def _assert_multifile_resume(self, *, max_provider_calls: int) -> None:
        # Identical basenames, offsets and overlapping patch text across files:
        # counts or line numbers alone cannot verify which file was reviewed.
        self._assert_large_diff_resume(
            79,
            {
                "alpha/data.py": 41,
                "beta/data.py": 43,
                "delta/data.py": 21,
                "gamma/data.py": 24,
            },
            pause_after=4,
            max_provider_calls=max_provider_calls,
        )

    def _assert_large_diff_resume(
        self,
        number: int,
        files: dict[str, int],
        *,
        pause_after: int,
        max_provider_calls: int | None = None,
    ) -> None:
        pr, headers, hunks = _large_diff_pr(self.gh_state, number, files)
        if len(files) > 1:
            self.assertGreater(len(pr["diff"].encode()), 512 * 1024)
        self.gh_state.check_runs = []
        provider, port = self._start_mock_provider()
        # Both the default-sized allowance and the 16-call profile are set
        # before the first call; a cold restart must not grant more calls.
        policy = self._write_trusted_policy(
            "large-file-policy", port, max_provider_calls=max_provider_calls
        )
        # Put the dispatch, output and throttle checkpoint on a later REST page.
        for n in range(100):
            self.gh_state.add_app_comment(number, f"Earlier conversation {n}")

        def records(kind):
            return [
                record
                for c in pr["comments"]
                for record in extract_v6_record_markers(c["body"], strict=True)
                if isinstance(record, kind)
            ]

        later_page_ids = set()
        reads_at_call, diffs = [], []

        def review(prompt):
            reads_at_call.append(later_page_ids.copy())
            # Capture exactly what arrived in the model request, including
            # offsets, context, UTF-8 text and duplicate lines or hunks.
            diffs.append(
                prompt.partition("<pull-request-diff>\n")[2].partition(
                    "\n</pull-request-diff>"
                )[0]
            )
            return {"summary": "Reviewed.", "comments": []}

        provider.review_for_prompt = review
        send = self.gh_server.RequestHandlerClass._send_json
        output_comments = []
        outputs_at_approval = []
        comments_path = f"/repos/{REPO_FULL}/issues/{number}/comments"
        reviews_path = f"/repos/{REPO_FULL}/pulls/{number}/reviews"

        def github_response(handler, status, payload, *, extra_headers=None):
            url = urllib.parse.urlsplit(handler.path)
            if url.path == comments_path and status == 201:
                if any(
                    isinstance(r, BatchOutputRecord)
                    for r in extract_v6_record_markers(payload["body"])
                ):
                    output_comments.append(payload["id"])
                    if len(output_comments) == pause_after:
                        extra_headers = {
                            "X-RateLimit-Remaining": "10",
                            "X-RateLimit-Reset": str(int(time.time()) + 600),
                        }
            if url.path == comments_path and handler.command == "GET" and status == 200:
                if int(urllib.parse.parse_qs(url.query).get("page", ["1"])[0]) > 1:
                    later_page_ids.update(c["id"] for c in payload)
            if (
                url.path == reviews_path
                and handler.command == "POST"
                and payload.get("state") == "APPROVED"
            ):
                outputs_at_approval.append(
                    [r.batch_id for r in records(BatchOutputRecord)]
                )
            return send(handler, status, payload, extra_headers=extra_headers)

        self.enterContext(
            patch.object(
                self.gh_server.RequestHandlerClass, "_send_json", github_response
            )
        )

        # End the first installed process during its wait. Start a separate
        # process in an empty directory with only the runner clock advanced.
        clock_fixture = textwrap.dedent("""
            import functools, runpy, sys, time
            from unittest.mock import patch
            from review_sensei_github.v6_pilot_runner import run_v6_pilot
            offset = int(sys.argv[1])
            sys.argv = sys.argv[2:]
            runner = functools.partial(run_v6_pilot, clock=lambda: time.time() + offset,
                                       sleeper=lambda seconds: None)
            with patch("review_sensei_github.v6_pilot_runner.run_v6_pilot", runner):
                runpy.run_path(sys.argv[0], run_name="__main__")
        """)

        def invoke(run, offset):
            work = self.tmp_path / str(run)
            work.mkdir()
            return self._push_review(
                number,
                HEAD_SHA,
                run,
                policy,
                work=work,
                runner_prefix=(
                    str(self.venv_python),
                    "-I",
                    "-c",
                    clock_fixture,
                    str(offset),
                ),
            )

        first = invoke(9169, 0)
        self.assertEqual(
            (first["status"], first["diagnostic"], first["model_calls_started"]),
            ("paused", "rate_limit_wait_exceeds_in_job_cap", pause_after),
            first,
        )
        (plan,) = records(BatchPlanRecord)
        (ticket,) = records(GitHubThrottleCheckpoint)
        self.assertFalse(ticket.claimed)
        if max_provider_calls is not None:
            self.assertEqual(plan.max_provider_calls, max_provider_calls)
        self.assertEqual(first["resume_after_epoch"], ticket.eligible_at)
        # Check the fixture exercised acquisition through the last directory
        # and the changed files' immutable base/head blobs before the wait.
        base_dirs = self.gh_state.trees[(BASE_SHA, False)]["tree"]
        reads = {path for method, path in self.gh_state.requests_log if method == "GET"}
        self.assertLessEqual(
            {f"/repos/{REPO_FULL}/git/trees/{d['sha']}" for d in base_dirs}, reads
        )
        read_blobs = {path.rsplit("/", 1)[1] for path in reads if "/git/blobs/" in path}
        expected_blobs = {
            sha
            for sha, raw in self.gh_state.blobs.items()
            if len(raw) >= 512 * 1024 - 1
        }
        self.assertEqual(len(expected_blobs), 2 * len(files))
        self.assertLessEqual(expected_blobs, read_blobs)
        self.assertEqual(
            {len(self.gh_state.blobs[sha]) for sha in expected_blobs},
            {512 * 1024 - 1, 512 * 1024 + 1},
        )
        self.assertEqual(
            (plan.base_sha, plan.merge_base_sha, plan.pr_head_sha, ticket.pr_head_sha),
            (BASE_SHA, BASE_SHA, HEAD_SHA, HEAD_SHA),
        )
        batch_ids = [b["batch_id"] for b in plan.batches]
        partition = [list(b["primary_hunk_ids"]) for b in plan.batches]
        self.assertGreater(len(partition), pause_after)
        self.assertEqual(max(map(len, partition)), 16)
        self.assertCountEqual([h for group in partition for h in group], hunks.keys())

        def path_for(hunk_id):
            return hunk_id.rsplit("#h", 1)[0]

        for path in files:
            self.assertEqual(
                [h for group in partition for h in group if path_for(h) == path],
                [h for h in hunks if path_for(h) == path],
                path,
            )
        prefix = [path_for(h) for group in partition[:pause_after] for h in group]
        if len(files) > 1:
            # The interruption must separate three distinct file states. Also
            # require a mixed-file request, not independent per-file reviews.
            self.assertGreater(len(partition), 8)
            self.assertLessEqual(len(partition), 16)
            self.assertEqual(sum(prefix.count(p) == n for p, n in files.items()), 1)
            self.assertEqual(sum(0 < prefix.count(p) < n for p, n in files.items()), 1)
            self.assertEqual(sum(p not in prefix for p in files), len(files) - 2)
            self.assertTrue(any(len({path_for(h) for h in g}) > 1 for g in partition))
        expected_diffs = [
            "".join(
                headers[path] + "".join(hunks[h] for h in ids)
                for path, ids in groupby(group, key=path_for)
            )
            for group in partition
        ]
        self.assertEqual(
            [b["diff_sha256"] for b in plan.batches],
            [hashlib.sha256(diff.encode()).hexdigest() for diff in expected_diffs],
        )
        self.assertEqual(diffs, expected_diffs[:pause_after])
        completed = records(BatchOutputRecord)
        self.assertEqual(
            [(r.batch_id, list(r.hunk_ids_reviewed)) for r in completed],
            list(zip(batch_ids[:pause_after], partition[:pause_after], strict=True)),
        )
        self.assertNotIn(("POST", reviews_path), self.gh_state.requests_log)
        self.assertEqual(pr["reviews"], [])
        self.assertIsNone(first.get("approval_review_id"))

        # A fresh process must not trust an incomplete checkpoint. Losing
        # an output and attributing an equal-sized hunk to the wrong file must
        # both prevent inference, checkpoint claims and approval.
        prefix_comments = set(output_comments)
        invalid_reads = [[c for c in pr["comments"] if c["id"] != output_comments[0]]]
        if len(files) > 1:
            original, *remaining = completed[0].hunk_ids_reviewed
            wrong_path = next(
                h
                for h in hunks
                if path_for(h) not in prefix and hunks[h] == hunks[original]
            )
            swapped_output = replace(
                completed[0], hunk_ids_reviewed=(wrong_path, *remaining)
            )
            old = format_v6_record_marker(completed[0])
            new = format_v6_record_marker(swapped_output)
            swapped_comments = [
                {**c, "body": c["body"].replace(old, new)}
                if c["id"] == output_comments[0]
                else c
                for c in pr["comments"]
            ]
            self.assertNotEqual(swapped_comments, pr["comments"])
            invalid_reads.append(swapped_comments)
        for i, invalid_comments in enumerate(invalid_reads):
            with patch.dict(pr, comments=invalid_comments.copy()):
                held = invoke(9170 + i, 600)
                self.assertEqual(
                    (held["status"], held["diagnostic"], held["model_calls_started"]),
                    ("hold", "v6_throttle_progress_unverified", 0),
                    held,
                )
                self.assertEqual(held["operation_model_calls_total"], "unknown")
                self.assertEqual(records(GitHubThrottleCheckpoint), [ticket])
                self.assertEqual(pr["comments"], invalid_comments)
                self.assertEqual(
                    (diffs, pr["reviews"]), (expected_diffs[:pause_after], [])
                )
                self.assertNotIn(("POST", reviews_path), self.gh_state.requests_log)

        checkpoint_comment = next(
            c["id"]
            for c in pr["comments"]
            if ticket in extract_v6_record_markers(c["body"])
        )
        later_page_ids.clear()
        final = invoke(9170 + len(invalid_reads), 600)
        self.assertEqual(
            records(GitHubThrottleCheckpoint), [ticket, replace(ticket, claimed=True)]
        )
        self.assertEqual(len(provider.request_sizes), len(diffs))
        self.assertLessEqual(max(provider.request_sizes), 256 * 1024)
        if len(partition) > plan.max_provider_calls:
            limit = plan.max_provider_calls
            self.assertEqual(
                (
                    final["status"],
                    final["diagnostic"],
                    final["operation_model_calls_total"],
                ),
                ("hold", "review_provider_call_budget_exhausted", limit),
                final,
            )
            self.assertEqual(
                (final["model_calls_started"], provider.calls),
                (limit - pause_after, limit),
            )
            self.assertEqual(diffs, expected_diffs[:limit])
            self.assertEqual(
                [r.batch_id for r in records(BatchOutputRecord)], batch_ids[:limit]
            )
            self.assertEqual((outputs_at_approval, pr["reviews"]), ([], []))
            self.assertIsNone(final.get("approval_review_id"))
            return
        self.assertEqual(final["status"], "completed", final)
        self.assertLessEqual(
            prefix_comments | {checkpoint_comment}, reads_at_call[pause_after]
        )
        self.assertEqual(diffs, expected_diffs)
        self.assertEqual(
            (
                final["model_calls_started"],
                final["operation_model_calls_total"],
                provider.calls,
            ),
            (len(partition) - pause_after, len(partition), len(partition)),
        )
        self.assertEqual([r.batch_id for r in records(BatchDispatchRecord)], batch_ids)
        outputs = records(BatchOutputRecord)
        self.assertEqual([r.batch_id for r in outputs], batch_ids)
        self.assertEqual([list(r.hunk_ids_reviewed) for r in outputs], partition)
        self.assertEqual(
            {r.plan_sha256 for r in outputs}, {canonical_sha256(record_to_dict(plan))}
        )
        self.assertEqual(outputs_at_approval, [batch_ids])
        self.assertEqual(
            [(r["state"], r["commit_id"]) for r in pr["reviews"]],
            [("COMMENTED", HEAD_SHA), ("APPROVED", HEAD_SHA)],
        )
        self.assertEqual(final["approval_review_id"], pr["reviews"][-1]["id"])

    def test_workflow_fresh_pr_analysis_and_cold_rerun_recovery(self) -> None:
        """Recover a landed COMMENT from the PR after SIGKILL, with its blocker still open."""
        provider, port = self._start_mock_provider()
        policy = self._write_trusted_policy("trusted-policy-t1", port)
        blocker = {
            "path": "src/app.py",
            "line": 2,
            "body": "Reject out-of-range indices before indexing the list.",
            "blocking": True,
            "severity": "high",
            "fix_effort": "small",
            "category": "correctness",
        }
        provider.review_for_prompt = lambda _: {
            "summary": "An out-of-range index raises IndexError.",
            "comments": [blocker],
            "learning_proposals": [],
        }
        number = 51
        operation = f"v6:{REPO_ID}:{number}:{HEAD_SHA[:12]}:pr_review_publish"
        review_path = f"/repos/{REPO_FULL}/pulls/{number}/reviews"
        pr = self.gh_state.ensure_pr(number)
        pr["user"] = {"type": "User", "id": 100, "login": "octocat"}

        def records(kind):
            return [
                record
                for comment in pr["comments"]
                for record in extract_v6_record_markers(comment["body"], strict=True)
                if isinstance(record, kind)
            ]

        # Kill after the fake accepts the actual review POST, before the HTTP reply.
        with tempfile.TemporaryDirectory(dir=self.tmp_path) as first:
            job = Path(first)
            args, env = self._push_review_command(number, HEAD_SHA, 9101, policy, job)
            with self.gh_state.lock:
                process = subprocess.Popen(
                    args,
                    env=env,
                    cwd=job,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                hook = _CrashHook(
                    "POST", review_path, process, after_review_accept=True
                )
                self.gh_state.crash_hook = hook
            with process:
                try:
                    stdout, stderr = process.communicate(timeout=45)
                finally:
                    if process.returncode is None:
                        process.kill()
            self.assertEqual(process.returncode, -signal.SIGKILL, stdout + stderr)
            self.assertTrue(hook.triggered)
            self.assertFalse((job / "outcome-9101.json").exists())
            self._assert_no_secret_leaks(stdout, stderr, job / "summary-9101.md")

        self.assertEqual(provider.calls, 1)
        self.assertEqual(len(pr["reviews"]), 1)
        review = pr["reviews"][0].copy()
        self.assertEqual(
            (review["state"], review["commit_id"]), ("COMMENTED", HEAD_SHA)
        )
        (thread,) = pr["threads"]
        self.assertFalse(thread["isResolved"])
        (saved,) = records(UnresolvedResultRecord)
        (dispatch,) = records(BatchDispatchRecord)
        (intent,) = records(WriteIntentRecord)
        self.assertEqual(dispatch.operation_id, operation)
        self.assertEqual((saved.operation_id, saved.pr_head_sha), (operation, HEAD_SHA))
        self.assertEqual(
            (intent.operation_id, intent.pr_head_sha), (operation, HEAD_SHA)
        )
        self.assertEqual(intent.payload_sha256, saved.payload_sha256)
        (finding,) = saved.findings_payload[0]["findings"]
        self.assertEqual(
            (finding["body"], finding["blocking"]), (blocker["body"], True)
        )
        self.assertEqual(records(CompletionReceiptRecord), [])
        self.assertEqual(self.gh_state.check_runs, [])
        first_token = self.gh_state.runner_write_tokens[-1]
        self.gh_state.set_run_attempt(
            "9101", 1, status="completed", conclusion="failure"
        )

        # The operation ID uses a 12-character prefix. A stale event with that
        # prefix must still be rejected before a writer or provider is used.
        wrong_head = HEAD_SHA[:12] + "b" * 28
        with tempfile.TemporaryDirectory(dir=self.tmp_path) as stale:
            args, env = self._push_review_command(
                number, wrong_head, 9103, policy, Path(stale)
            )
            before = len(self.gh_state.requests_log)
            refused = subprocess.run(
                args, cwd=stale, env=env, capture_output=True, text=True, timeout=45
            )
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("v6_pr_head_mismatch", refused.stderr)
        stale_requests = self.gh_state.requests_log[before:]
        self.assertIn(("GET", f"/repos/{REPO_FULL}/pulls/{number}"), stale_requests)
        self.assertTrue(all(method == "GET" for method, _ in stale_requests))
        self.assertEqual(provider.calls, 1)

        # Supply only a fresh workflow event and trusted policy. The successor has
        # no previous job directory, saved outcome, operation ID or result input.
        with tempfile.TemporaryDirectory(dir=self.tmp_path) as second:
            job = Path(second)
            args, env = self._push_review_command(number, HEAD_SHA, 9102, policy, job)
            before = len(self.gh_state.requests_log)
            replay = subprocess.run(
                args, cwd=job, env=env, capture_output=True, text=True, timeout=45
            )
            self.assertEqual(replay.returncode, 0, replay.stderr + replay.stdout)
            outcome = job / "outcome-9102.json"
            report = json.loads(outcome.read_text())
            self._assert_no_secret_leaks(
                self.worker_log,
                replay.stdout,
                replay.stderr,
                outcome,
                job / "summary-9102.md",
            )

        self.assertEqual(
            (report["status"], report["coordinator_state"]),
            ("completed", "IDLE"),
            report,
        )
        self.assertTrue(report["reconciled_from_existing_effect"])
        self.assertTrue(report["lease_released"])
        self.assertIn(first_token, self.gh_state.revoked_tokens)
        self._assert_coordinator_slot_state(
            pr_number=number, run_id=9102, expected_state="IDLE"
        )
        self.assertEqual((report["model_calls_started"], provider.calls), (0, 1))
        recovery_reads = self.gh_state.requests_log[before:]
        self.assertIn(
            ("GET", f"/repos/{REPO_FULL}/issues/{number}/comments"), recovery_reads
        )
        self.assertIn(("GET", review_path), recovery_reads)
        self.assertEqual(self.gh_state.requests_log.count(("POST", review_path)), 1)
        self.assertEqual(pr["reviews"], [review])
        self.assertEqual(records(BatchDispatchRecord), [dispatch])
        self.assertEqual(records(UnresolvedResultRecord), [saved])
        check_operation = f"v6:{REPO_ID}:{number}:{HEAD_SHA}:check"
        intents = records(WriteIntentRecord)
        self.assertEqual([r for r in intents if r.operation_id == operation], [intent])
        (check_intent,) = [r for r in intents if r.operation_id == check_operation]
        self.assertEqual(len(intents), 2)
        self.assertEqual(
            (check_intent.effect_kind, check_intent.pr_head_sha),
            ("check_run", HEAD_SHA),
        )
        receipts = records(CompletionReceiptRecord)
        (receipt,) = [r for r in receipts if r.operation_id == operation]
        (check_receipt,) = [r for r in receipts if r.operation_id == check_operation]
        self.assertEqual(len(receipts), 2)
        self.assertEqual(
            (
                receipt.operation_id,
                receipt.github_effect_id,
                receipt.payload_sha256,
                receipt.writer_epoch,
            ),
            (operation, review["id"], intent.payload_sha256, intent.writer_epoch),
        )
        self.assertEqual(
            [(c["head_sha"], c["conclusion"]) for c in self.gh_state.check_runs],
            [(HEAD_SHA, "failure")],
        )
        (check_run,) = self.gh_state.check_runs
        self.assertEqual(
            (
                check_receipt.operation_id,
                check_receipt.github_effect_id,
                check_receipt.payload_sha256,
                check_receipt.writer_epoch,
            ),
            (
                check_operation,
                check_run["id"],
                check_intent.payload_sha256,
                check_intent.writer_epoch,
            ),
        )
        self.assertEqual(report["check_conclusion"], "failure")
        self.assertIn(
            "approval_blocking_thread_open", report["post_delivery_diagnostics"]
        )
        self.assertNotIn("approval_review_id", report)
        self.assertEqual(self.gh_state.graphql_mutation_attempts, 0)
        self.assertEqual(
            [(t["id"], t["isResolved"]) for t in pr["threads"]], [(thread["id"], False)]
        )

    def test_head_change_rebase_after_crash_reconciles_and_publishes_new_head(
        self,
    ) -> None:
        """Test 2: Run 1 crashes on HEAD_A after review #1; PR advances to HEAD_B; Run 2 reconciles HEAD_A and publishes review #2 for HEAD_B to IDLE."""

        provider_state, provider_port = self._start_mock_provider()
        policy_dir = self._write_trusted_policy("trusted-policy-t2", provider_port)
        op_a = f"v6:{REPO_ID}:52:{HEAD_SHA[:12]}:pr_review_publish"
        op_b = f"v6:{REPO_ID}:52:{HEAD_SHA_B[:12]}:pr_review_publish"

        self.gh_state.ensure_pr(52, head_sha=HEAD_SHA)
        self.gh_state.set_run_attempt(
            "9201", 1, status="in_progress", conclusion=None, head_sha=HEAD_SHA
        )
        out_r1 = self.tmp_path / "outcome-52-r1.json"
        sum_r1 = self.tmp_path / "summary-52-r1.md"
        cwd_r1 = self.tmp_path / "cwd-52-r1"
        cwd_r1.mkdir()

        provider_env = {
            "OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY,
            "REVIEWSENSEI_PROVIDER": "openai-compatible",
            "REVIEWSENSEI_MODEL": "gpt-4o-mini",
        }
        proc_r1 = subprocess.Popen(
            self._runner_argv(
                pr_number=52,
                operation_id=None,
                run_id=9201,
                run_attempt=1,
                head_sha=HEAD_SHA,
                outcome_path=out_r1,
                step_summary_path=sum_r1,
                analyze_fresh_pr=True,
                policy_root=policy_dir,
            ),
            cwd=str(cwd_r1),
            env=self._runner_env(run_id=9201, run_attempt=1, extra_env=provider_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        with self.gh_state.lock:
            self.gh_state.crash_hook = _CrashHook(
                method="POST",
                path=f"/repos/{REPO_FULL}/issues/52/comments",
                body_contains="reviewsensei:v6:receipt:v1",
                runner=proc_r1,
            )
        rc_r1 = proc_r1.wait(timeout=30)
        stdout_r1 = proc_r1.stdout.read() if proc_r1.stdout else ""
        stderr_r1 = proc_r1.stderr.read() if proc_r1.stderr else ""
        if proc_r1.stdout:
            proc_r1.stdout.close()
        if proc_r1.stderr:
            proc_r1.stderr.close()
        self.assertEqual(rc_r1, -signal.SIGKILL, stderr_r1)
        self.assertTrue(self.gh_state.crash_hook.triggered)

        # Mark Run 1 failed and advance PR head to HEAD_SHA_B (rebase / new push).
        self.gh_state.set_run_attempt(
            "9201", 1, status="completed", conclusion="failure", head_sha=HEAD_SHA
        )
        with self.gh_state.lock:
            self.gh_state.prs[52]["head_sha"] = HEAD_SHA_B
            head_b_blob = self.gh_state.store_blob(
                b"def pick(items, idx):\n    # validate index\n    return items[idx]\n"
            )
            self.gh_state.trees[(HEAD_SHA_B, True)] = {
                "sha": HEAD_SHA_B,
                "truncated": False,
                "tree": [
                    {
                        "path": "src/app.py",
                        "type": "blob",
                        "sha": head_b_blob,
                        "mode": "100644",
                    }
                ],
            }
            self.gh_state.commits[HEAD_SHA_B] = [BASE_SHA]
        self.gh_state.set_run_attempt(
            "9202", 1, status="in_progress", conclusion=None, head_sha=HEAD_SHA_B
        )
        out_r2 = self.tmp_path / "outcome-52-r2.json"
        sum_r2 = self.tmp_path / "summary-52-r2.md"
        cwd_r2 = self.tmp_path / "cwd-52-r2"
        cwd_r2.mkdir()
        res_r2 = subprocess.run(
            self._runner_argv(
                pr_number=52,
                operation_id=None,
                run_id=9202,
                run_attempt=1,
                head_sha=HEAD_SHA_B,
                outcome_path=out_r2,
                step_summary_path=sum_r2,
                analyze_fresh_pr=True,
                policy_root=policy_dir,
            ),
            cwd=str(cwd_r2),
            env=self._runner_env(run_id=9202, run_attempt=1, extra_env=provider_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res_r2.returncode, 0, res_r2.stderr + res_r2.stdout)
        parsed_r2 = json.loads(out_r2.read_text(encoding="utf-8"))
        self.assertEqual(parsed_r2["status"], "completed")
        self.assertEqual(parsed_r2["coordinator_state"], "IDLE")
        self.assertTrue(parsed_r2["lease_released"])
        self.assertEqual(parsed_r2["generation"], 2)
        self.assertEqual(parsed_r2["model_calls_started"], 1)
        self._assert_coordinator_slot_state(
            pr_number=52, run_id=9202, expected_state="IDLE"
        )
        with provider_state.lock:
            self.assertEqual(provider_state.calls, 2)

        reviews = list(self.gh_state.prs[52]["reviews"])
        self.assertEqual(len(reviews), 2)
        self.assertEqual([r["commit_id"] for r in reviews], [HEAD_SHA, HEAD_SHA_B])
        check_op_b = f"v6:{REPO_ID}:52:{HEAD_SHA_B}:check"
        receipts = [
            rec
            for c in self.gh_state.prs[52]["comments"]
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, CompletionReceiptRecord)
        ]
        self.assertEqual({r.operation_id for r in receipts}, {op_a, op_b, check_op_b})
        intents = [
            rec
            for c in self.gh_state.prs[52]["comments"]
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, WriteIntentRecord)
        ]
        self.assertEqual(
            {(i.operation_id, i.effect_kind) for i in intents},
            {
                (op_a, "pr_review_publish"),
                (op_b, "pr_review_publish"),
                (check_op_b, "check_run"),
            },
        )
        (check_run,) = self.gh_state.check_runs
        self.assertEqual(check_run["head_sha"], HEAD_SHA_B)
        (check_receipt,) = [r for r in receipts if r.operation_id == check_op_b]
        self.assertEqual(check_receipt.github_effect_id, check_run["id"])
        self._assert_no_secret_leaks(
            self.worker_log,
            stdout_r1,
            stderr_r1,
            out_r1,
            sum_r1,
            res_r2.stdout,
            res_r2.stderr,
            out_r2,
            sum_r2,
        )

    def test_partial_middle_batch_continues_and_remaining_uses_only_that_batch(
        self,
    ) -> None:
        provider, port = self._start_mock_provider()
        policy_root = self._write_trusted_policy("partial-batch-policy", port)
        policy_file = policy_root / ".reviewsensei.yml"
        policy = yaml.safe_load(policy_file.read_text())
        policy["advanced"]["review_work"] = {"mode": "unified"}
        policy["advanced"]["resources"] = {"max_provider_calls": 16}
        policy["github"]["reviews"] = "auto-approve"
        policy_file.write_text(yaml.safe_dump(policy))

        # Two files share three real planner batches. The third batch belongs
        # to the same file as the second and has its own hunk identity.
        diffs = []
        compare_files = []
        trees = {BASE_SHA: [], HEAD_SHA: []}
        # Widths fill the 256 KiB prompt window: 28 narrow hunks, then 8
        # wide hunks, and the last wide hunk alone.
        for path, numbers, width in (
            ("first.py", range(1, 29), 8800),
            ("shared.py", range(29, 38), 30400),
        ):
            before, after, hunks = [], [], []
            for number in numbers:
                line = len(before) + 1
                replacement = f"unit_{number:02} " + "x" * width
                before.extend(["old\n", "separator\n"])
                after.extend([replacement + "\n", "separator\n"])
                hunks.append(f"@@ -{line} +{line} @@\n-old\n+{replacement}\n")
            patch = "".join(hunks)
            diffs.append(
                f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n{patch}"
            )
            compare_files.append(
                {"filename": path, "status": "modified", "patch": patch}
            )
            for revision, contents in ((BASE_SHA, before), (HEAD_SHA, after)):
                blob = self.gh_state.store_blob("".join(contents).encode())
                trees[revision].append(
                    {"path": path, "type": "blob", "mode": "100644", "sha": blob}
                )
        pr = self.gh_state.ensure_pr(42, diff="".join(diffs))
        pr["compare_files"] = compare_files
        for revision, entries in trees.items():
            self.gh_state.trees[(revision, True)] = {
                "sha": revision,
                "truncated": False,
                "tree": entries,
            }
        seen = []
        refuse_middle = True
        stop_after_six = False
        middle_scope = set(range(29, 37))
        reviewed_prefix = set()

        def review(prompt):
            scope = set(map(int, re.findall(r"\+unit_(\d+) ", prompt)))
            seen.append(scope)
            should_refuse = 36 in scope
            if stop_after_six and scope <= middle_scope:
                should_refuse = len(reviewed_prefix) == 6
                if not should_refuse:
                    reviewed_prefix.update(scope)
            # Syntactically valid and larger than the retained summary allowance.
            summary = "x" * 32000 if refuse_middle and should_refuse else "Reviewed."
            return {"summary": summary, "comments": []}

        provider.review_for_prompt = review
        repo = {
            "id": REPO_ID,
            "full_name": REPO_FULL,
            "fork": False,
            "default_branch": "main",
        }
        push = {
            "repository": repo,
            "action": "synchronize",
            "pull_request": {
                "number": 42,
                "head": {"sha": HEAD_SHA, "repo": repo},
            },
        }

        def invoke(run_id, attempt, event, payload, ref):
            self.gh_state.set_run_attempt(
                str(run_id), attempt, status="in_progress", conclusion=None
            )
            event_path = self.tmp_path / f"event-{run_id}-{attempt}.json"
            event_path.write_text(json.dumps(payload))
            outcome = self.tmp_path / f"outcome-{run_id}-{attempt}.json"
            command = self._runner_argv(
                pr_number=pr["number"],
                operation_id=None,
                run_id=run_id,
                run_attempt=attempt,
                outcome_path=outcome,
                step_summary_path=self.tmp_path / "summary.md",
                analyze_fresh_pr=True,
                policy_root=policy_root,
            ) + ["--event", event, "--workflow-event-path", str(event_path)]
            proc = subprocess.run(
                command,
                cwd=self.tmp_path,
                env=self._runner_env(
                    run_id=run_id,
                    run_attempt=attempt,
                    extra_env={
                        "OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY,
                        "GITHUB_REF": ref,
                        "GITHUB_EVENT_NAME": event,
                        "GITHUB_REPOSITORY": REPO_FULL,
                        "GITHUB_REPOSITORY_ID": str(REPO_ID),
                        "GITHUB_ACTOR": "octocat",
                        "GITHUB_ACTOR_ID": "100",
                        "GITHUB_TRIGGERING_ACTOR": "octocat",
                    },
                ),
                capture_output=True,
                text=True,
                timeout=55,
            )
            self.assertTrue(outcome.exists(), proc.stderr)
            result = json.loads(outcome.read_text())
            self.gh_state.set_run_attempt(
                str(run_id),
                attempt,
                status="completed",
                conclusion="success" if proc.returncode == 0 else "failure",
            )
            return result, proc.returncode

        def records(kind):
            return [
                r
                for c in pr["comments"]
                for r in extract_v6_record_markers(c["body"], strict=True)
                if isinstance(r, kind)
            ]

        first, rc = invoke(9751, 1, "pull_request", push, "refs/pull/42/merge")
        self.assertNotEqual(rc, 0, first)
        self.assertEqual(first["diagnostic"], "v6_batch_partial:output_budget", first)
        self.assertEqual(first["status"], "hold")
        (plan,) = records(BatchPlanRecord)
        # Eight wide hunks fill the prompt window. Optional inventory
        # yields to required evidence, not the reverse.
        self.assertEqual([len(b["primary_hunk_ids"]) for b in plan.batches], [28, 8, 1])
        for batch in plan.batches:
            packing = batch["request_packing"]
            self.assertEqual(packing["input_window_bytes"], 256 * 1024)
            self.assertLess(batch["prompt_bytes"], packing["sized_request_bytes"])
            self.assertLessEqual(
                packing["sized_request_bytes"], packing["input_window_bytes"]
            )
        first_scope, last_scope = set(range(1, 29)), {37}
        self.assertEqual(seen, [first_scope, middle_scope, last_scope, middle_scope])
        self.assertEqual(len(provider.request_sizes), len(seen))
        self.assertGreater(provider.request_sizes[0], 240 * 1024)
        self.assertGreater(provider.request_sizes[1], 232 * 1024)
        self.assertEqual(first["operation_model_calls_total"], 4)
        first_id, middle_id, third_id = [b["batch_id"] for b in plan.batches]
        self.assertEqual(
            [(r.batch_id, r.provider_calls) for r in records(BatchOutputRecord)],
            [(first_id, 1), (third_id, 1)],
        )
        stops = records(BatchAttemptRecord)
        self.assertEqual([s.attempt for s in stops], [1, 2])
        for stop in stops:
            self.assertEqual(
                (stop.batch_id, stop.provider_calls, stop.diagnostic),
                (middle_id, 1, first["diagnostic"]),
            )
            self.assertEqual(stop.status, "incomplete")
            self.assertTrue(stop.has_checkpoint)
        self.assertIsNone(first.get("approval_review_id"))
        self.assertEqual(pr["reviews"], [])

        refuse_middle = False
        replay, rc = invoke(9751, 2, "pull_request", push, "refs/pull/42/merge")
        self.assertNotEqual(rc, 0, replay)
        self.assertEqual((replay["status"], replay["model_calls_started"]), ("hold", 0))
        self.assertEqual(len(seen), 4)
        self.assertEqual(pr["reviews"], [])
        self.assertNotIn(
            ("POST", f"/repos/{REPO_FULL}/pulls/42/reviews"), self.gh_state.requests_log
        )

        self.gh_state.maintainer_dispatch_runs.add("9752")
        remaining = {
            "repository": repo,
            "sender": {"type": "User", "id": 100, "login": "octocat"},
            "inputs": {"pull_request_number": "42", "review_remaining": True},
        }
        final, rc = invoke(9752, 1, "workflow_dispatch", remaining, "refs/heads/main")
        self.assertEqual(rc, 0, final)
        self.assertEqual(
            (final["status"], final["model_calls_started"]), ("completed", 1)
        )
        self.assertEqual(seen[4:], [middle_scope])
        self.assertEqual(
            [(r.batch_id, r.provider_calls) for r in records(BatchOutputRecord)],
            [(first_id, 1), (third_id, 1), (middle_id, 1)],
        )
        self.assertEqual([r["commit_id"] for r in pr["reviews"]], [HEAD_SHA])

        # A smaller inner allocation finishes six hunks inside the middle
        # batch before the failure. A clean process must carry that credit.
        pr = self.gh_state.ensure_pr(43, diff="".join(diffs))
        pr["compare_files"] = compare_files
        push["pull_request"]["number"] = 43
        remaining["inputs"]["pull_request_number"] = "43"
        # Two wide hunks fit; three do not. The failed inner batch stays a pair.
        policy["advanced"]["review_work"]["batch_diff_bytes"] = 75_000
        policy_file.write_text(yaml.safe_dump(policy))
        seen.clear()
        refuse_middle = True
        stop_after_six = True
        held, rc = invoke(9753, 1, "pull_request", push, "refs/pull/43/merge")
        self.assertNotEqual(rc, 0, held)
        self.assertEqual(held["status"], "hold", held)
        self.assertIn(last_scope, seen)
        pending = middle_scope - reviewed_prefix
        # Inner batches are not ordered by source line. Retain six distinct
        # covered identities and require the exact failed pair on resume.
        self.assertEqual(len(reviewed_prefix), 6)
        self.assertEqual(len(pending), 2)
        self.assertEqual(
            [scope for scope in seen if scope <= middle_scope][-1], pending
        )
        self.assertFalse(pr["reviews"])
        count = len(seen)
        refuse_middle = False
        self.gh_state.maintainer_dispatch_runs.add("9754")
        final, rc = invoke(9754, 1, "workflow_dispatch", remaining, "refs/heads/main")
        self.assertEqual((rc, final["status"]), (0, "completed"), final)
        self.assertEqual(seen[count:], [pending])
        self.assertEqual([r["commit_id"] for r in pr["reviews"]], [HEAD_SHA])
        self.assertLessEqual(max(provider.request_sizes), 256 * 1024)

    def _push_review_command(
        self, number: int, head: str, run: int, policy: Path, job: Path
    ) -> tuple[list[str], dict[str, str]]:
        repository = {"full_name": REPO_FULL, "id": REPO_ID, "fork": False}

        event = job / f"push-{run}.json"
        event.write_text(
            json.dumps(
                {
                    "action": "synchronize",
                    "repository": repository,
                    "pull_request": {
                        "number": number,
                        "head": {"sha": head, "repo": repository},
                    },
                }
            )
        )
        self.gh_state.set_run_attempt(
            str(run), 1, status="in_progress", conclusion=None, head_sha=head
        )
        args = self._runner_argv(
            pr_number=number,
            operation_id=None,
            run_id=run,
            head_sha=head,
            outcome_path=job / f"outcome-{run}.json",
            step_summary_path=job / f"summary-{run}.md",
            analyze_fresh_pr=True,
            policy_root=policy,
            expected_bot_login=None,
        )
        env = self._runner_env(
            run_id=run,
            pr_number=number,
            extra_env={
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_REPOSITORY": REPO_FULL,
                "GITHUB_REPOSITORY_ID": str(REPO_ID),
                "GITHUB_REF": f"refs/pull/{number}/merge",
                "OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY,
            },
        )
        return [*args, "--workflow-event-path", str(event)], env

    def _push_review(
        self,
        number: int,
        head: str,
        run: int,
        policy: Path,
        *,
        runner_prefix: tuple[str, ...] = (),
        work: Path | None = None,
    ) -> dict[str, Any]:
        work = work or self.tmp_path
        args, env = self._push_review_command(number, head, run, policy, work)
        outcome = work / f"outcome-{run}.json"
        result = subprocess.run(
            [*runner_prefix, *args],
            env=env,
            cwd=work,
            capture_output=True,
            text=True,
            timeout=45,
        )
        self.assertTrue(outcome.is_file(), result.stderr)
        report = json.loads(outcome.read_text())
        self.assertEqual(
            result.returncode,
            0 if report["status"] in {"completed", "paused", "skipped"} else 1,
            report,
        )
        self.gh_state.set_run_attempt(
            str(run),
            1,
            status="completed",
            conclusion="success" if result.returncode == 0 else "failure",
            head_sha=head,
        )
        return report

    def test_installed_retry_uses_configured_reserve_and_warns_once(self) -> None:
        provider, port = self._start_mock_provider()
        policy = self._write_trusted_policy(
            "reserve-policy", port, max_provider_calls=1
        )
        source = policy / ".reviewsensei.yml"
        settings = yaml.safe_load(source.read_text())
        settings["advanced"]["review_work"] = {"mode": "unified"}
        settings["advanced"]["resources"]["provider_call_reserve"] = 3
        source.write_text(yaml.safe_dump(settings))
        number, run = 82, 9282
        pr = self.gh_state.ensure_pr(number)

        def review(_prompt):
            # Three invalid JSON replies require all three paid corrections.
            provider.invalid_review = provider.calls <= 3
            return {"summary": "Reviewed.", "comments": []}

        provider.review_for_prompt = review
        result = self._push_review(number, HEAD_SHA, run, policy)
        self.assertEqual(result["status"], "completed", result)
        self.assertEqual(
            (provider.calls, result["operation_model_calls_total"]), (4, 4)
        )
        records = [
            item
            for comment in pr["comments"]
            for item in extract_v6_record_markers(comment["body"])
        ]
        (plan,) = [item for item in records if isinstance(item, BatchPlanRecord)]
        self.assertEqual((plan.max_provider_calls, plan.provider_call_reserve), (1, 3))
        (output,) = [item for item in records if isinstance(item, BatchOutputRecord)]
        usage = output.accounting.usage
        self.assertEqual((output.provider_calls, usage.metered_calls), (4, 4))
        self.assertEqual((usage.structural_retries, usage.transport_retries), (3, 0))
        self.assertEqual(usage.input_bytes, sum(provider.request_sizes))
        summary = self.tmp_path / f"summary-{run}.md"
        markdown = summary.read_text()
        self.assertEqual(markdown.count("Provider call reserve"), 1)
        self.assertIn(
            "Provider call reserve used 3 of 3 extra primary calls (base 1, total 4 of 4)",
            markdown,
        )
        self._assert_no_secret_leaks(summary)

    def test_installed_ollama_equivalence_preserves_original_blocking_thread(
        self,
    ) -> None:
        number = 71
        policy = self.tmp_path / "equivalence-policy"
        policy.mkdir()
        pr = self.gh_state.ensure_pr(number)
        self.gh_state.trees[(BASE_SHA, True)]["tree"] = []
        decision_requests = []
        verification_heads = []
        review_comment = {}

        def answer_decision(state):
            if "prior_findings" in state:
                return {"old0": "same_at_2"}
            return {
                "c0000_kind": "behavioral_defect",
                "c0000_evidence": "supported",
                "c0000_next": "continue",
                "c0000_duplicate": "different_concern",
            }

        class OllamaFixture(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                wire = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if wire["model"] == "fixture-decider":
                    state = json.loads(json.loads(wire["prompt"])["untrusted_state"])
                    decision_requests.append(
                        (self.path, "Authorization" in self.headers, wire, state)
                    )
                    result = answer_decision(state)
                elif wire["model"] == "fixture-review":
                    if "<untrusted-candidate-findings>" in wire["prompt"]:
                        verification_heads.append(pr["head_sha"])
                        result = {"head_sha": pr["head_sha"], "assessments": []}
                    else:
                        result = {
                            "summary": "Unchecked index",
                            "comments": [review_comment],
                        }
                else:
                    self.send_error(404)
                    return
                body = json.dumps(
                    {
                        "model": wire["model"],
                        "done": True,
                        "done_reason": "stop",
                        "eval_count": 20,
                        "response": json.dumps(result),
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = self.enterContext(
            _QuietThreadingHTTPServer(("127.0.0.1", 0), OllamaFixture)
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        endpoint = f"http://127.0.0.1:{server.server_port}/api"
        (policy / ".reviewsensei.yml").write_text(
            yaml.safe_dump(
                {
                    "schema": 1,
                    "github": {"writes": True},
                    "inference": {"backend": "local-ollama", "model": "fixture-review"},
                    "advanced": {
                        "endpoint": {
                            "base_url": endpoint,
                            "allow_custom_endpoint": True,
                        }
                    },
                    "decision": {
                        "enabled": True,
                        "provider": "ollama",
                        "model": "fixture-decider",
                        "base_url": endpoint,
                    },
                }
            ),
            encoding="utf-8",
        )

        def push(head, parent, path, function, claim, run):
            # Relative to the common empty base, each head adds a module. Relative
            # to the published first head the module and function have been renamed.
            source = f"def {function}(values, index):\n    return values[index]\n"
            hunk = f"@@ -0,0 +1,2 @@\n+def {function}(values, index):\n+    return values[index]\n"
            pr.update(
                head_sha=head,
                compare_files=[{"filename": path, "status": "added", "patch": hunk}],
                diff=f"diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n{hunk}",
            )
            self.gh_state.trees[(head, True)] = {
                "sha": head,
                "truncated": False,
                "tree": [
                    {
                        "path": path,
                        "type": "blob",
                        "mode": "100644",
                        "sha": self.gh_state.store_blob(source.encode()),
                    }
                ],
            }
            self.gh_state.commits[head] = [parent]

            review_comment.update(
                path=path,
                line=2,
                body=claim,
                blocking=True,
                severity="high",
                fix_effort="small",
                category="correctness",
            )
            outcome = self._push_review(number, head, run, policy)
            self.assertEqual(outcome["status"], "completed", outcome)
            self.assertEqual(outcome["check_conclusion"], "failure", outcome)
            self.assertNotIn("approval_review_id", outcome)
            return next(
                record.findings_payload[0]
                for comment in pr["comments"]
                for record in extract_v6_record_markers(comment["body"], strict=True)
                if isinstance(record, UnresolvedResultRecord)
                and record.pr_head_sha == head
            )

        first = push(
            HEAD_SHA,
            BASE_SHA,
            "src/select.py",
            "select",
            "An out-of-range index raises before select can return.",
            7101,
        )
        (original_thread,) = pr["threads"]
        self.assertEqual(first["findings"][0]["path"], "src/select.py")
        second = push(
            HEAD_SHA_B,
            HEAD_SHA,
            "src/lookup.py",
            "lookup",
            "Lookup aborts when index reaches the list length.",
            7102,
        )
        triages = []
        associations = []
        for path, has_authorization, wire, state in decision_requests:
            self.assertEqual(path, "/api/generate")
            self.assertFalse(has_authorization)
            self.assertIs(wire["stream"], False)
            if "prior_findings" in state:
                associations.append((state, wire["format"]))
            else:
                self.assertIn("candidates", state)
                triages.append(state)

        # Each single-candidate head needs one triage; only the second has a
        # published finding to compare. A repeated dispatch would consume budget.
        self.assertCountEqual(
            [state["head_sha"] for state in triages], [HEAD_SHA, HEAD_SHA_B]
        )
        self.assertEqual(verification_heads, [HEAD_SHA_B])
        first_triage = next(state for state in triages if state["head_sha"] == HEAD_SHA)
        ((association, association_schema),) = associations
        self.assertEqual(association["head_sha"], HEAD_SHA_B)
        self.assertEqual(
            association["prior_findings"]["old0"]["thread_id"], original_thread["id"]
        )
        self.assertEqual(association["new_finding"]["path"], "src/lookup.py")
        self.assertEqual(
            association["new_finding"]["witnesses"]["same_at_2"], "return values[index]"
        )
        self.assertIn("same_at_2", association_schema["properties"]["old0"]["enum"])
        (row,) = second["prior_finding_dispositions"]
        self.assertEqual(
            (row["fingerprint"], row["new_finding_id"], row["thread_id"]),
            (
                first_triage["candidates"][0]["fingerprint"],
                association["new_finding"]["id"],
                original_thread["id"],
            ),
        )
        self.assertEqual(
            (row["status"], row["head_sha"], row["evidence_path"]),
            ("still_present", HEAD_SHA_B, "src/lookup.py"),
        )
        self.assertIn("return values[index]", row["evidence_excerpt"])
        self.assertEqual(second["comments"], [])
        self.assertEqual(
            [(t["id"], t["isResolved"]) for t in pr["threads"]],
            [(original_thread["id"], False)],
        )
        self.assertEqual(self.gh_state.graphql_mutation_attempts, 0)

    def test_writer_mint_refusal_preserves_previous_owner_on_new_head(self) -> None:
        slot_key = build_v6_slot_key(
            host="github.com",
            app_id=APP_ID,
            installation_id=INSTALLATION_ID,
            base_repo_id=REPO_ID,
            pr_number=61,
        )
        db_path = self.tmp_path / "mint-refusal.sqlite"
        self.worker_url = self._start_bridge({slot_key: db_path})
        provider, port = self._start_mock_provider()
        policy = self._write_trusted_policy("mint-refusal", port)
        pr = self.gh_state.ensure_pr(61)
        first = self._push_review(61, HEAD_SHA, 6101, policy)
        self.assertEqual(first["status"], "completed", first["diagnostic"])
        self.assertTrue(first["lease_released"])
        first_calls = provider.calls
        first_comments = len(pr["comments"])
        issued = self._assert_coordinator_slot_state(
            pr_number=61, run_id=6101, expected_state="IDLE"
        )
        self.assertIsNotNone(issued["owner_comment_id"])
        self.assertIsNotNone(issued["owner_record_sha256"])

        third_head = "e" * 40
        self.gh_state.refuse_writer_mint = True
        for attempt_idx, (head, run, epoch) in enumerate(
            ((HEAD_SHA_B, 6102, 2), (third_head, 6103, 3)), start=1
        ):
            with self.gh_state.lock:
                self.gh_state.commits[head] = [pr["head_sha"]]
                self.gh_state.trees[(head, True)] = {
                    **self.gh_state.trees[(pr["head_sha"], True)],
                    "sha": head,
                }
                pr["head_sha"] = head
            refused = self._push_review(61, head, run, policy)
            self.assertEqual(refused["diagnostic"], "v6_lease_unauthorized_tuple")
            # A later acquisition can reconstruct a missing fence from the owner
            # comment. Check the stored value as soon as each refusal returns.
            with closing(
                sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)
            ) as db:
                row = db.execute(
                    "SELECT unissued_predecessor FROM v6_pr_slot WHERE slot_key = ?",
                    (slot_key,),
                ).fetchone()
            self.assertIsNotNone(row, f"missing slot after refusal at epoch {epoch}")
            self.assertIsInstance(row[0], str, f"missing fence at epoch {epoch}")
            self.assertEqual(
                json.loads(row[0]),
                {"reservation_epoch": epoch, "lease_epoch": 1, "head_sha": HEAD_SHA},
            )
            self.assertEqual(self.gh_state.runner_mint_attempt_count, 1 + attempt_idx)
            self.assertEqual(self.gh_state.runner_mint_count, 1)
            self.assertEqual(provider.calls, first_calls)
            self.assertEqual(len(pr["comments"]), first_comments)
            self.assertEqual(len(pr["reviews"]), 1)
            slot = self._assert_coordinator_slot_state(
                pr_number=61, run_id=run, expected_state="IDLE"
            )
            self.assertEqual((slot["generation"], slot["lease_epoch"]), (2, epoch))
            self.assertIsNone(slot["reservation_id"])
            self.assertEqual(slot["owner_comment_id"], issued["owner_comment_id"])
            self.assertEqual(slot["owner_record_sha256"], issued["owner_record_sha256"])

        self.gh_state.refuse_writer_mint = False
        # Restart the Worker bridge before retrying to prove SQLite fence retention.
        self._stop_bridge_proc(self.bridge_proc)
        self.worker_url = self._start_bridge({slot_key: db_path})
        retry = self._push_review(61, third_head, 6104, policy)
        self.assertEqual(retry["status"], "completed", retry["diagnostic"])
        self.assertTrue(retry["lease_released"])
        owners = [
            record
            for comment in pr["comments"]
            for record in extract_v6_record_markers(comment["body"], strict=True)
            if isinstance(record, OwnerMarkerRecord)
        ]
        self.assertEqual(
            [(r.generation, r.lease_epoch, r.pr_head_sha) for r in owners],
            [(1, 1, HEAD_SHA), (2, 4, third_head)],
        )
        self.assertEqual(self.gh_state.runner_mint_count, 2)
        self.assertEqual(
            [r["commit_id"] for r in pr["reviews"]], [HEAD_SHA, third_head]
        )

    def test_push_reviews_whole_new_head_after_partial_analysis_hold(self) -> None:
        provider, port = self._start_mock_provider()
        policy = self._write_trusted_policy("partial-review", port)
        pr = self.gh_state.ensure_pr(58, head_sha=HEAD_SHA)

        def records() -> list[Any]:
            return [
                r
                for comment in pr["comments"]
                for r in extract_v6_record_markers(comment["body"], strict=True)
            ]

        provider.invalid_review = True
        partial = self._push_review(58, HEAD_SHA, 9801, policy)
        self.assertEqual(partial["status"], "hold", partial["diagnostic"])
        self.assertGreater(provider.calls, 0)
        self.assertIn(
            f"model_calls: {partial['model_calls_started']} during this phase",
            (self.tmp_path / "summary-9801.md").read_text(encoding="utf-8"),
        )
        old_calls = provider.calls
        (attempt,) = [r for r in records() if isinstance(r, BatchAttemptRecord)]
        (owner,) = [r for r in records() if isinstance(r, OwnerMarkerRecord)]
        # Persist the historical partial-attempt wire format, independently of
        # how the current adapter reports its synthetic incomplete response.
        legacy = replace(
            attempt, status="partial", diagnostic="v6_batch_incomplete_coverage"
        )
        hold = DurableHoldRecord(
            record_id=f"hold:{owner.operation_id}:{owner.generation}:{owner.lease_epoch}",
            slot_key=owner.slot_key,
            generation=owner.generation,
            lease_epoch=owner.lease_epoch,
            operation_id=owner.operation_id,
            pr_head_sha=HEAD_SHA,
            reason_code=legacy.diagnostic,
            missing_evidence=(
                f"batch_attempt:{legacy.batch_id}:attempt:{legacy.attempt}:calls:{legacy.provider_calls}:status:partial",
            ),
            held_at=owner.acquired_at,
        )
        for comment in pr["comments"]:
            markers = extract_v6_record_markers(comment["body"], strict=True)
            if attempt in markers:
                comment["body"] = format_v6_record_marker(legacy)
            elif any(isinstance(r, DurableHoldRecord) for r in markers):
                comment["body"] = format_v6_record_marker(hold)
        if hold not in records():
            self.gh_state.add_app_comment(58, format_v6_record_marker(hold))
        old_comments = [(c["id"], c["body"]) for c in pr["comments"]]
        same = self._push_review(58, HEAD_SHA, 9802, policy)
        self.assertEqual(
            (same["coordinator_state"], same["model_calls_started"]), ("HOLD", 0)
        )
        self.assertEqual(provider.calls, old_calls)
        self.assertEqual(pr["reviews"], [])

        provider.invalid_review = False
        provider.expected_diff_line = "# validate index"
        with self.gh_state.lock:
            pr["head_sha"] = HEAD_SHA_B
            self.gh_state.commits[HEAD_SHA_B] = [HEAD_SHA]
            old_tree = self.gh_state.trees[(HEAD_SHA, True)]["tree"]
            self.gh_state.trees[(HEAD_SHA_B, True)] = {
                "sha": HEAD_SHA_B,
                "truncated": False,
                "tree": [
                    *old_tree,
                    {
                        "path": "new.py",
                        "type": "blob",
                        "mode": "100644",
                        "sha": self.gh_state.store_blob(b"value = 42\n"),
                    },
                ],
            }
        fresh = self._push_review(58, HEAD_SHA_B, 9803, policy)
        self.assertEqual(fresh["status"], "completed", fresh["diagnostic"])
        self.assertTrue(fresh["lease_released"])
        self.assertGreater(fresh["model_calls_started"], 0)
        self.assertEqual(fresh["model_calls_started"], provider.calls - old_calls)
        self.assertTrue(provider.saw_expected_diff)
        (plan,) = [
            r
            for r in records()
            if isinstance(r, BatchPlanRecord) and r.pr_head_sha == HEAD_SHA_B
        ]
        outputs = [
            r
            for r in records()
            if isinstance(r, BatchOutputRecord) and r.operation_id == plan.operation_id
        ]
        self.assertEqual(
            {r.batch_id for r in outputs if r.review_status == "complete"},
            {b["batch_id"] for b in plan.batches},
        )
        self.assertGreaterEqual(
            sum(len(b["primary_hunk_ids"]) for b in plan.batches), 2
        )
        self.assertEqual(
            [review["commit_id"] for review in pr["reviews"]], [HEAD_SHA_B]
        )
        self.assertEqual(
            old_comments,
            [(c["id"], c["body"]) for c in pr["comments"][: len(old_comments)]],
        )
        self.assertEqual(
            self._push_review(58, HEAD_SHA_B, 9804, policy)["model_calls_started"], 0
        )
        self.assertEqual(len(pr["reviews"]), 1)

    def _interrupt_native_review(
        self, pr_number: int, run: int, *, after_submit: bool
    ) -> None:
        self.gh_state.ensure_pr(pr_number)
        self.gh_state.set_run_attempt(
            str(run), 1, status="in_progress", conclusion=None
        )
        findings = self.tmp_path / "original.json"
        findings.write_text(
            json.dumps(
                {
                    "findings": [
                        {"path": "src/app.py", "line": 2, "body": "Review the change."}
                    ],
                    "required_evidence_digests": [],
                }
            )
        )
        with subprocess.Popen(
            self._runner_argv(
                pr_number=pr_number,
                operation_id=None,
                run_id=run,
                outcome_path=self.tmp_path / "original-outcome.json",
                step_summary_path=self.tmp_path / "original.md",
                initial_findings_path=findings,
            ),
            cwd=self.tmp_path,
            env=self._runner_env(run_id=run, pr_number=pr_number),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as old_run:
            with self.gh_state.lock:
                self.gh_state.crash_hook = _CrashHook(
                    method="POST",
                    path=(
                        f"/repos/{REPO_FULL}/issues/{pr_number}/comments"
                        if after_submit
                        else f"/repos/{REPO_FULL}/pulls/{pr_number}/reviews"
                    ),
                    body_contains="reviewsensei:v6:receipt:v1"
                    if after_submit
                    else None,
                    runner=old_run,
                )
            old_run.communicate(timeout=30)
            self.assertEqual(old_run.returncode, -signal.SIGKILL)
        self.gh_state.set_run_attempt(
            str(run), 1, status="completed", conclusion="failure"
        )

    def test_new_head_gets_one_read_only_review_while_prior_github_write_is_uncertain(
        self,
    ) -> None:
        provider, port = self._start_mock_provider()
        policy = self._write_trusted_policy("deferred-publication", port)
        self._interrupt_native_review(59, 9901, after_submit=False)
        pr = self.gh_state.prs[59]
        # Replace the interrupted review intent with an unscanned native write
        # surface (review_thread_mutation) so the prior write remains uncertain
        # across head movement under Option 1.
        with self.gh_state.lock:
            rewritten = 0
            for c in pr["comments"]:
                recs = extract_v6_record_markers(c["body"])
                updated = [
                    replace(
                        r,
                        effect_kind="review_thread_mutation",
                        target_location="/graphql",
                    )
                    if isinstance(r, WriteIntentRecord)
                    else r
                    for r in recs
                ]
                if updated != recs:
                    self.assertEqual(len(updated), 1)
                    c["body"] = format_v6_record_marker(updated[0])
                    rewritten += 1
            self.assertGreaterEqual(rewritten, 1)
        held = self._push_review(59, HEAD_SHA, 9902, policy)
        self.assertEqual(
            (held["coordinator_state"], held["diagnostic"]),
            ("HOLD", "unproved_non_submission_after_intent"),
        )
        self.assertEqual(pr["reviews"], [])
        self.assertEqual(provider.calls, 0)
        old_ledger = [(c["id"], c["body"]) for c in pr["comments"]]
        native_intents = [
            r
            for _, body in old_ledger
            for r in extract_v6_record_markers(body)
            if isinstance(r, WriteIntentRecord)
        ]
        self.assertEqual(len(native_intents), 1)
        self.assertEqual(native_intents[0].pr_head_sha, HEAD_SHA)
        mints = self.gh_state.runner_mint_count

        with self.gh_state.lock:
            pr["head_sha"] = HEAD_SHA_B
            self.gh_state.commits[HEAD_SHA_B] = [HEAD_SHA]
            self.gh_state.trees[(HEAD_SHA_B, True)] = {
                "sha": HEAD_SHA_B,
                "truncated": False,
                "tree": [
                    *self.gh_state.trees[(HEAD_SHA, True)]["tree"],
                    {
                        "path": "new.py",
                        "type": "blob",
                        "mode": "100644",
                        "sha": self.gh_state.store_blob(b"new_value = 42\n"),
                    },
                ],
            }
        provider.expected_diff_line = "new_value = 42"
        fresh = self._push_review(59, HEAD_SHA_B, 9903, policy)
        self.assertEqual(fresh["status"], "hold", fresh["diagnostic"])
        self.assertEqual(fresh["diagnostic"], "unproved_non_submission_after_intent")
        self.assertEqual(fresh.get("analyzed_head_sha"), HEAD_SHA_B)
        self.assertGreater(provider.calls, 0)
        self.assertEqual(fresh["model_calls_started"], provider.calls)
        self.assertTrue(provider.saw_expected_diff)
        summary = (self.tmp_path / "summary-9903.md").read_text(encoding="utf-8")
        self.assertIn(HEAD_SHA_B, summary)
        self.assertIn("Publication is waiting", summary)
        self.assertIn(f"model_calls: {provider.calls} during this phase", summary)
        paid = provider.calls
        replay = self._push_review(59, HEAD_SHA_B, 9904, policy)
        self.assertEqual(replay["diagnostic"], "v6_head_analysis_already_started")
        self.assertEqual(replay["model_calls_started"], 0)
        self.assertEqual(provider.calls, paid)
        self.assertEqual(self.gh_state.runner_mint_count, mints)
        self.assertEqual(pr["reviews"], [])
        self.assertEqual([(c["id"], c["body"]) for c in pr["comments"]], old_ledger)
        self._assert_coordinator_slot_state(
            pr_number=59, run_id=9904, run_attempt=1, expected_state="HOLD"
        )

    def test_new_head_recovers_orphaned_review_intent_after_revocation(
        self,
    ) -> None:
        provider, port = self._start_mock_provider()
        policy = self._write_trusted_policy("stale-head-recovery", port)
        self._interrupt_native_review(76, 9961, after_submit=False)
        pr = self.gh_state.prs[76]
        held = self._push_review(76, HEAD_SHA, 9962, policy)
        self.assertEqual(
            (held["coordinator_state"], held["diagnostic"]),
            ("HOLD", "unproved_non_submission_after_intent"),
        )
        self.assertEqual(pr["reviews"], [])
        self.assertEqual(provider.calls, 0)

        with self.gh_state.lock:
            pr["head_sha"] = HEAD_SHA_B
            self.gh_state.commits[HEAD_SHA_B] = [HEAD_SHA]
            self.gh_state.trees[(HEAD_SHA_B, True)] = {
                "sha": HEAD_SHA_B,
                "truncated": False,
                "tree": [
                    *self.gh_state.trees[(HEAD_SHA, True)]["tree"],
                    {
                        "path": "new.py",
                        "type": "blob",
                        "mode": "100644",
                        "sha": self.gh_state.store_blob(b"new_value = 42\n"),
                    },
                ],
            }
        provider.expected_diff_line = "new_value = 42"
        fresh = self._push_review(76, HEAD_SHA_B, 9963, policy)
        self.assertEqual(fresh["status"], "completed", fresh)
        self.assertEqual(len(pr["reviews"]), 1)
        self.assertEqual(pr["reviews"][0]["commit_id"], HEAD_SHA_B)
        self._assert_coordinator_slot_state(
            pr_number=76, run_id=9963, run_attempt=1, expected_state="IDLE"
        )

    def test_new_heads_get_analysis_when_worker_cannot_confirm_listed_review(
        self,
    ) -> None:
        provider, port = self._start_mock_provider()
        policy = self._write_trusted_policy("unconfirmed-review", port)
        self._interrupt_native_review(60, 9950, after_submit=True)
        pr = self.gh_state.prs[60]
        (review,) = pr["reviews"]
        self.assertEqual(review["commit_id"], HEAD_SHA)
        self.gh_state.unavailable_review_ids.add(review["id"])
        mints = self.gh_state.runner_mint_count
        old_comments = [(c["id"], c["body"]) for c in pr["comments"]]
        (intent,) = [
            rec
            for _, body in old_comments
            for rec in extract_v6_record_markers(body)
            if isinstance(rec, WriteIntentRecord)
        ]

        def advance(head: str, source: str = HEAD_SHA) -> None:
            with self.gh_state.lock:
                self.gh_state.commits[head] = [pr["head_sha"]]
                pr["head_sha"] = head
                self.gh_state.trees[(head, True)] = {
                    "sha": head,
                    "truncated": False,
                    "tree": list(self.gh_state.trees[(source, True)]["tree"]),
                }

        advance(HEAD_SHA_B)
        first = self._push_review(60, HEAD_SHA_B, 9951, policy)
        self.assertIn(
            ("GET", f"/repos/{REPO_FULL}/pulls/60/reviews/{review['id']}"),
            self.gh_state.requests_log,
        )
        self.assertEqual(
            (first["status"], first["diagnostic"], first["coordinator_state"]),
            ("hold", "v6_lease_reconciliation_evidence_invalid", "HOLD"),
        )
        self.assertEqual(first.get("analyzed_head_sha"), HEAD_SHA_B)
        self.assertGreater(first["model_calls_started"], 0)
        self.assertEqual(first["model_calls_started"], provider.calls)
        replay = self._push_review(60, HEAD_SHA_B, 9952, policy)
        self.assertEqual(
            (replay["diagnostic"], replay["model_calls_started"]),
            ("v6_head_analysis_already_started", 0),
        )
        self.assertEqual(first["model_calls_started"], provider.calls)

        advance("c" * 40)
        following = self._push_review(60, "c" * 40, 9953, policy)
        self.assertEqual(
            (following["analyzed_head_sha"], following["diagnostic"]),
            ("c" * 40, first["diagnostic"]),
        )
        self.assertGreater(following["model_calls_started"], 0)
        self.assertEqual([(c["id"], c["body"]) for c in pr["comments"]], old_comments)

        # A conflicting old receipt likewise gates only publication. The
        # authorized old writer and its GitHub intent stay in the ledger.
        for effect_id in (review["id"], review["id"] + 1):
            receipt = CompletionReceiptRecord(
                record_id=f"receipt:{effect_id}",
                operation_id=intent.operation_id,
                writer_epoch=intent.writer_epoch,
                github_effect_id=effect_id,
                payload_sha256=intent.payload_sha256,
                completed_at="2026-01-01T00:00:00Z",
            )
            self.gh_state.add_app_comment(60, format_v6_record_marker(receipt))
        conflicted_comments = [(c["id"], c["body"]) for c in pr["comments"]]
        conflict_head = "f" * 40
        advance(conflict_head)
        conflicting = self._push_review(60, conflict_head, 9954, policy)
        self.assertEqual(
            (conflicting.get("analyzed_head_sha"), conflicting["diagnostic"]),
            (conflict_head, "conflicting_immutable_records"),
            (self.tmp_path / "summary-9954.md").read_text(encoding="utf-8"),
        )
        self.assertGreater(conflicting["model_calls_started"], 0)

        # Coverage follows the current diff, including unsupported binary input.
        advance("e" * 40, BASE_SHA)
        self.gh_state.trees[("e" * 40, True)]["tree"].append(
            {
                "path": "sample.bin",
                "mode": "100644",
                "type": "blob",
                "sha": self.gh_state.store_blob(b"\x00\x01"),
            }
        )
        binary = self._push_review(60, "e" * 40, 9955, policy)
        self.assertEqual(
            (
                binary["status"],
                binary.get("analyzed_head_sha"),
                binary["model_calls_started"],
            ),
            ("hold", "e" * 40, 0),
        )
        self.assertIn(
            "coverage for this head is partial",
            (self.tmp_path / "summary-9955.md").read_text(encoding="utf-8"),
        )
        self.assertEqual(pr["reviews"], [review])
        self.assertEqual(self.gh_state.runner_mint_count, mints)
        self.assertEqual(
            [(c["id"], c["body"]) for c in pr["comments"]], conflicted_comments
        )

    def test_same_run_lost_reply_after_fresh_analysis_reconciles_cleanly(self) -> None:
        """Test 3: Fresh PR analysis + GitHub accepts review #1 and drops HTTP reply -> same Run 1 reconciles to IDLE."""

        provider_state, provider_port = self._start_mock_provider()
        policy_dir = self._write_trusted_policy("trusted-policy-t3", provider_port)

        self.gh_state.ensure_pr(53, head_sha=HEAD_SHA)
        self.gh_state.set_run_attempt("9301", 1, status="in_progress", conclusion=None)
        with self.gh_state.lock:
            self.gh_state.drop_reply_hook = _DropReplyHook(
                method="POST",
                path=f"/repos/{REPO_FULL}/pulls/53/reviews",
            )

        out_r1 = self.tmp_path / "outcome-53-r1.json"
        sum_r1 = self.tmp_path / "summary-53-r1.md"
        cwd_r1 = self.tmp_path / "cwd-53-r1"
        cwd_r1.mkdir()
        provider_env = {
            "OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY,
            "REVIEWSENSEI_PROVIDER": "openai-compatible",
            "REVIEWSENSEI_MODEL": "gpt-4o-mini",
        }
        res_r1 = subprocess.run(
            self._runner_argv(
                pr_number=53,
                operation_id=None,
                run_id=9301,
                run_attempt=1,
                head_sha=HEAD_SHA,
                outcome_path=out_r1,
                step_summary_path=sum_r1,
                analyze_fresh_pr=True,
                policy_root=policy_dir,
            ),
            cwd=str(cwd_r1),
            env=self._runner_env(run_id=9301, run_attempt=1, extra_env=provider_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res_r1.returncode, 0, res_r1.stderr + res_r1.stdout)
        self.assertIsNotNone(self.gh_state.drop_reply_hook)
        assert self.gh_state.drop_reply_hook is not None
        self.assertTrue(self.gh_state.drop_reply_hook.triggered)

        parsed = json.loads(out_r1.read_text(encoding="utf-8"))
        self.assertEqual(parsed["status"], "completed")
        self.assertEqual(parsed["coordinator_state"], "IDLE")
        self.assertTrue(parsed["lease_released"])
        self.assertEqual(parsed["model_calls_started"], 1)
        self.assertTrue(parsed["reconciled_from_existing_effect"])
        self.assertTrue(parsed["reconciled_after_lost_write"])
        self._assert_coordinator_slot_state(
            pr_number=53, run_id=9301, expected_state="IDLE"
        )
        with provider_state.lock:
            self.assertEqual(provider_state.calls, 1)
        self.assertEqual(len(self.gh_state.prs[53]["reviews"]), 1)
        review_op = f"v6:{REPO_ID}:53:{HEAD_SHA[:12]}:pr_review_publish"
        check_op = f"v6:{REPO_ID}:53:{HEAD_SHA}:check"
        receipts = [
            rec
            for c in self.gh_state.prs[53]["comments"]
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, CompletionReceiptRecord)
        ]
        self.assertEqual(len(receipts), 2)
        self.assertEqual({r.operation_id for r in receipts}, {review_op, check_op})
        intents = [
            rec
            for c in self.gh_state.prs[53]["comments"]
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, WriteIntentRecord)
        ]
        self.assertEqual(
            {(i.operation_id, i.effect_kind) for i in intents},
            {(review_op, "pr_review_publish"), (check_op, "check_run")},
        )
        (check_run,) = self.gh_state.check_runs
        self.assertEqual(check_run["head_sha"], HEAD_SHA)
        (check_receipt,) = [r for r in receipts if r.operation_id == check_op]
        self.assertEqual(check_receipt.github_effect_id, check_run["id"])
        self._assert_no_secret_leaks(
            self.worker_log,
            res_r1.stdout,
            res_r1.stderr,
            out_r1,
            sum_r1,
        )

    def test_large_human_inventory_and_visible_parts_resume_exactly(self) -> None:
        """Run the installed host at 100/250 findings with a mid-publication crash."""
        from review_sensei_github.v6_fresh_analysis import (
            _review_result_to_unresolved_payload,
            restore_v6_finding,
        )

        from review_sensei.context import finding_lifecycle_for_comment
        from review_sensei.human_assessment import finding_instance_fingerprint
        from review_sensei.models import ReviewComment, ReviewResult

        policy = self.tmp_path / "publication-policy"
        policy.mkdir()
        (policy / ".reviewsensei.yml").write_text(
            "schema: 1\ngithub:\n  writes: true\n  reviews: auto-approve\n",
            encoding="utf-8",
        )
        for number, size, damage in (
            (71, 100, None),
            (72, 250, None),
            (73, 250, "edited"),
            (74, 250, "missing"),
            (75, 250, "lost_response"),
        ):
            with self.subTest(size=size, damage=damage):
                findings = tuple(
                    ReviewComment(
                        path=f"src/widgets/variant_{n:03}.py",
                        line=None,
                        side="FILE",
                        body=(
                            f"Finding {n:03}: verify the café widget’s stored label.\n\n"
                            + " ".join(
                                f"The display row {j} for variant {n} retains a literal `<label>`, "
                                f'"quoted value", and an escaped pipe `a|b`. '
                                f"Compare the résumé before storing row {j + 1}."
                                for j in range(1 + n % 13)
                            )
                            + f"\n\nEvidence and expected behavior for variant {n:03}."
                        ),
                        blocking=n % 3 == 0,
                        effective_blocking=n % 3 == 0,
                        needs_human=n % 3 == 1,
                        severity="medium",
                        category="correctness",
                    )
                    for n in range(size)
                )
                pr = self.gh_state.ensure_pr(number)
                operation = f"v6:{REPO_ID}:{number}:{HEAD_SHA[:12]}:pr_review_publish"
                payloads, _ = _review_result_to_unresolved_payload(
                    ReviewResult(
                        summary="Verified widget label constraints.",
                        comments=findings,
                        provider="fixture",
                        model="fixture",
                        review_status="complete",
                    ),
                    diff_sha256="c" * 64,
                )
                findings_path = self.tmp_path / f"findings-{number}.json"
                findings_path.write_text(
                    json.dumps({"findings": payloads}, ensure_ascii=False),
                    encoding="utf-8",
                )

                def publication_run(
                    run: int, *, use_file: bool
                ) -> tuple[list[str], Path, dict[str, str]]:
                    self.gh_state.set_run_attempt(
                        str(run), 1, status="in_progress", conclusion=None
                    )
                    outcome = self.tmp_path / f"outcome-{run}.json"
                    self.assertFalse(outcome.exists())
                    return (
                        self._runner_argv(
                            pr_number=number,
                            operation_id=operation,
                            run_id=run,
                            outcome_path=outcome,
                            step_summary_path=self.tmp_path / f"summary-{run}.md",
                            initial_findings_path=findings_path if use_file else None,
                            policy_root=policy,
                        ),
                        outcome,
                        self._runner_env(run_id=run, pr_number=number),
                    )

                def visible_parts() -> list[dict[str, Any]]:
                    return [
                        c
                        for c in pr["comments"]
                        if c["body"].startswith("## ReviewSensei Detail (")
                    ]

                run_id = number * 100
                argv, outcome, env = publication_run(run_id, use_file=True)
                if size == 100:
                    completed = subprocess.run(
                        argv,
                        cwd=self.tmp_path,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=90,
                    )
                else:
                    with subprocess.Popen(
                        argv,
                        cwd=self.tmp_path,
                        env=env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    ) as proc:
                        # The crash either follows the second part's acceptance
                        # (before receipt), or occurs just before the third intent.
                        lost_response = damage == "lost_response"
                        with self.gh_state.lock:
                            hook = _CrashHook(
                                "POST",
                                f"/repos/{REPO_FULL}/issues/{number}/comments",
                                proc,
                                body_contains=(
                                    "## ReviewSensei Detail (2/"
                                    if lost_response
                                    else f"intent:{operation}:detail:2:"
                                ),
                                after_review_accept=lost_response,
                            )
                            self.gh_state.crash_hook = hook
                        try:
                            stdout, stderr = proc.communicate(timeout=90)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.communicate()
                            self.fail(
                                "installed runner never reached the publication interruption"
                            )
                        self.assertTrue(hook.triggered, stdout + stderr)
                        self.assertEqual(proc.returncode, -signal.SIGKILL)
                    self.gh_state.set_run_attempt(
                        str(run_id), 1, status="completed", conclusion="failure"
                    )
                    self.assertFalse(pr["reviews"])
                    self.assertEqual(len(visible_parts()), 2)
                    original_parts = [(c["id"], c["body"]) for c in visible_parts()]
                    visible_ids = {cid for cid, _ in original_parts}
                    earlier_ledger = [
                        (c["id"], c["body"])
                        for c in pr["comments"]
                        if c["id"] not in visible_ids
                    ]
                    if damage == "edited":
                        # Keep the receipt and hidden effect marker; alter only benign prose.
                        first = visible_parts()[0]
                        content, _, marker = first["body"].rpartition("\n\n")
                        first["body"] = (
                            f"{content}\n\nThe wording was edited.\n\n{marker}"
                        )
                    elif damage == "missing":
                        pr["comments"].remove(visible_parts()[0])
                    argv, outcome, env = publication_run(run_id + 1, use_file=False)
                    completed = subprocess.run(
                        argv,
                        cwd=self.tmp_path,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=90,
                    )
                    actual_by_id = {c["id"]: c["body"] for c in pr["comments"]}
                    self.assertTrue(
                        all(
                            actual_by_id.get(cid) == body
                            for cid, body in earlier_ledger
                        )
                    )
                    if damage in {"edited", "missing"}:
                        self.assertEqual(
                            completed.returncode, 1, completed.stdout + completed.stderr
                        )
                        self.assertEqual(
                            json.loads(outcome.read_text())["diagnostic"],
                            "v6_review_detail_unverified",
                        )
                        self.assertFalse(pr["reviews"])
                        self.assertLessEqual(len(visible_parts()), 2)
                        self.assertEqual(self.gh_state.graphql_mutation_attempts, 0)
                        continue
                    self.assertEqual(
                        [(c["id"], c["body"]) for c in visible_parts()[:2]],
                        original_parts,
                    )

                self.assertEqual(
                    completed.returncode, 0, completed.stdout + completed.stderr
                )
                # The synthetic initial-result loader is charged once on first use.
                # The cold continuation must not charge the operation again.
                self.assertEqual(
                    json.loads(outcome.read_text())["model_calls_started"],
                    int(size == 100),
                )
                (review,) = pr["reviews"]
                self.assertEqual(review["state"], "COMMENTED")
                self.assertEqual(review["commit_id"], HEAD_SHA)
                details = visible_parts()
                self.assertGreaterEqual(len(details), 1 if size == 100 else 3)
                self.assertEqual(review["body"].count("#issuecomment-"), len(details))
                self.assertTrue(
                    all(len(c["body"].encode()) <= 65_536 for c in details + [review])
                )
                self.assertEqual(
                    re.findall(
                        r"\*\*(RS-[0-9A-F]{6,64}) —",
                        review["body"] + "\n" + "\n".join(c["body"] for c in details),
                    ),
                    re.findall(
                        r"\*\*(RS-[0-9A-F]{6,64}) —", str(payloads[0]["review_body"])
                    ),
                )
                published = (
                    review["body"] + "\n" + "\n".join(c["body"] for c in details)
                )
                for n in range(size):
                    self.assertEqual(
                        published.count(
                            f"Evidence and expected behavior for variant {n:03}."
                        ),
                        1,
                    )
                records = [
                    r
                    for c in pr["comments"]
                    for r in extract_v6_record_markers(c["body"], strict=True)
                ]
                prefix = f"{operation}:detail:"
                original_epochs = {
                    r.operation_id: r.writer_epoch
                    for r in records
                    if isinstance(r, WriteIntentRecord)
                    and r.operation_id.startswith(prefix)
                }
                self.assertEqual(
                    original_epochs,
                    {
                        r.operation_id: r.writer_epoch
                        for r in records
                        if isinstance(r, CompletionReceiptRecord)
                        and r.operation_id.startswith(prefix)
                    },
                )
                (manifest,) = [
                    r for r in records if isinstance(r, ResultManifestRecord)
                ]
                from review_sensei_github.v6_post_delivery import (
                    _reconstruct_partitioned_review_result,
                )

                restored = _reconstruct_partitioned_review_result(
                    repository=REPO_FULL,
                    pull_request=number,
                    manifest_rec=manifest,
                    result_parts=[
                        r for r in records if isinstance(r, ResultPartRecord)
                    ],
                )
                assert restored is not None
                recovered = [
                    restore_v6_finding(row)
                    for row in restored.findings_payload[0]["findings"]
                ]
                self.assertEqual(recovered, list(findings))
                self.assertEqual(
                    len({finding_instance_fingerprint(c) for c in recovered}), size
                )
                if size == 250 and damage is None:
                    # A new commit gets a cold reader, not the staged input or any
                    # in-memory ledger objects from the writer above.
                    def read_next_head(comments):
                        with patch.dict(
                            pr, {"head_sha": HEAD_SHA_B, "comments": comments}
                        ):
                            result = subprocess.run(
                                [
                                    str(self.venv_python),
                                    "-I",
                                    str(
                                        ROOT
                                        / "tests/fixtures/v6_cold_prior_inventory.py"
                                    ),
                                ],
                                cwd=self.tmp_path,
                                env=env,
                                capture_output=True,
                                text=True,
                                input=json.dumps(
                                    dict(
                                        owner=OWNER,
                                        repo=REPO,
                                        repository_id=REPO_ID,
                                        pull_request=number,
                                        current_head_sha=HEAD_SHA_B,
                                        expected_app_id=APP_ID,
                                        expected_bot_login=BOT_LOGIN,
                                        expected_bot_user_id=BOT_USER_ID,
                                    )
                                ),
                                timeout=90,
                            )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        return json.loads(result.stdout)

                    baseline = read_next_head(pr["comments"])
                    self.assertEqual(
                        baseline.get("head"), HEAD_SHA, baseline.get("diagnostic")
                    )
                    rows = baseline["findings"]
                    self.assertEqual(len(rows), size)
                    for source, row in zip(
                        findings, sorted(rows, key=lambda r: r["path"]), strict=True
                    ):
                        self.assertEqual(
                            (
                                row["prior_head_sha"],
                                row["instance"],
                                row["fingerprint"],
                                row["path"],
                                row["body"],
                                row["blocking"],
                                row["effective_blocking"],
                                row.get("needs_human", False),
                            ),
                            (
                                HEAD_SHA,
                                finding_instance_fingerprint(source),
                                finding_lifecycle_for_comment(source).fingerprint,
                                source.path,
                                source.body,
                                source.blocking,
                                source.effective_blocking,
                                source.needs_human,
                            ),
                        )
                    for missing in (
                        manifest.part_comment_ids[-1],
                        details[1]["id"],
                        details[-1]["id"],
                    ):
                        with self.subTest(missing=missing):
                            broken = read_next_head(
                                [c for c in pr["comments"] if c["id"] != missing]
                            )
                            self.assertEqual(
                                broken.get("diagnostic"),
                                "v6_prior_inventory_unverified",
                                f"new head restored {len(broken.get('findings', []))}/{size} after the part was removed",
                            )
                    for reviews in (
                        [],
                        [{**review, "body": "Edited lead.\n\n" + review["body"]}],
                    ):
                        with (
                            self.subTest(native_present=bool(reviews)),
                            patch.dict(pr, {"reviews": reviews}),
                        ):
                            self.assertEqual(
                                read_next_head(pr["comments"]).get("diagnostic"),
                                "v6_prior_inventory_unverified",
                            )
                    self.assertEqual(pr["reviews"], [review])
                    self.assertEqual(self.gh_state.graphql_mutation_attempts, 0)
                if damage != "lost_response":
                    # A later replay must not accept a vanished visible continuation
                    # or an inventory part copied to a different GitHub comment ID.
                    last_run = run_id + int(size == 250)
                    self.gh_state.set_run_attempt(
                        str(last_run), 1, status="completed", conclusion="success"
                    )
                    if size == 250:
                        pr["comments"].remove(details[-1])
                        diagnostic = "approval_review_details_unverified"
                    else:
                        original = next(
                            c
                            for c in pr["comments"]
                            if c["id"] == manifest.part_comment_ids[0]
                        )
                        self.gh_state.add_app_comment(number, original["body"])
                        pr["comments"].remove(original)
                        diagnostic = "approval_review_result_unverified"
                    argv, outcome, env = publication_run(last_run + 1, use_file=False)
                    replayed = subprocess.run(
                        argv,
                        cwd=self.tmp_path,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=90,
                    )
                    self.assertEqual(
                        replayed.returncode, 0, replayed.stdout + replayed.stderr
                    )
                    replay = json.loads(outcome.read_text())
                    self.assertEqual(replay["model_calls_started"], 0)
                    self.assertIn(diagnostic, replay["post_delivery_diagnostics"])
                    self.assertEqual(pr["reviews"], [review])
                    self.assertEqual(self.gh_state.graphql_mutation_attempts, 0)

    def test_large_pr_tree_split_partitioned_result_recovery_and_orphan_hold(
        self,
    ) -> None:
        """Test 4: >512 KiB PR splits compare -> trees -> blobs -> multi-batch -> multi-part ledger + cold recovery + orphan HOLD."""

        provider_state, provider_port = self._start_mock_provider()
        provider_state.comment_path = "src/big.py"
        provider_state.large_envelope_comments = 8
        policy_dir = self._write_trusted_policy("trusted-policy-t4", provider_port)
        policy_sha = hashlib.sha256(
            (policy_dir / ".reviewsensei.yml").read_bytes()
        ).hexdigest()
        self.assertRegex(policy_sha, r"^[0-9a-f]{64}$")

        base_sha = "1" * 40
        merge_base_sha = "2" * 40
        head_t4 = "e" * 40
        dir_base = "3" * 40
        dir_head = "4" * 40
        # The materialized replacement itself must need multiple requests,
        # independently of the oversized compare response that triggers blob reads.
        rows = range(10_000)
        big_base_text = "\n".join(f"row_{i} = {i}" for i in rows)
        big_head_text = "\n".join(f"row_{i} = {i + 50000}" for i in rows)
        self.assertGreater(
            len(big_base_text.encode()) + len(big_head_text.encode()), 256 * 1024
        )
        with self.gh_state.lock:
            blob_big_base = self.gh_state.store_blob(big_base_text.encode("utf-8"))
            blob_big_head = self.gh_state.store_blob(big_head_text.encode("utf-8"))
            blob_bin = self.gh_state.store_blob(b"\x00\x01binary-data\xff")
            blob_ren = self.gh_state.store_blob(b"renamed-unchanged\n")
            # ?recursive=1 returns truncated: true -> recursive directory walk
            self.gh_state.trees[(merge_base_sha, True)] = {
                "sha": merge_base_sha,
                "truncated": True,
                "tree": [],
            }
            self.gh_state.trees[(merge_base_sha, False)] = {
                "sha": merge_base_sha,
                "truncated": False,
                "tree": [
                    {"path": "src", "type": "tree", "sha": dir_base, "mode": "040000"},
                    {
                        "path": "old.txt",
                        "type": "blob",
                        "sha": blob_ren,
                        "mode": "100644",
                    },
                ],
            }
            self.gh_state.trees[(dir_base, False)] = {
                "sha": dir_base,
                "truncated": False,
                "tree": [
                    {
                        "path": "big.py",
                        "type": "blob",
                        "sha": blob_big_base,
                        "mode": "100644",
                    },
                ],
            }
            self.gh_state.trees[(head_t4, True)] = {
                "sha": head_t4,
                "truncated": True,
                "tree": [],
            }
            self.gh_state.trees[(head_t4, False)] = {
                "sha": head_t4,
                "truncated": False,
                "tree": [
                    {"path": "src", "type": "tree", "sha": dir_head, "mode": "040000"},
                    {
                        "path": "new.txt",
                        "type": "blob",
                        "sha": blob_ren,
                        "mode": "100644",
                    },
                    {
                        "path": "bin.dat",
                        "type": "blob",
                        "sha": blob_bin,
                        "mode": "100644",
                    },
                ],
            }
            self.gh_state.trees[(dir_head, False)] = {
                "sha": dir_head,
                "truncated": False,
                "tree": [
                    {
                        "path": "big.py",
                        "type": "blob",
                        "sha": blob_big_head,
                        "mode": "100644",
                    },
                ],
            }

        pr54 = self.gh_state.ensure_pr(54, head_sha=head_t4, base_sha=base_sha)
        pr54["merge_base_sha"] = merge_base_sha
        pr54["compare_json_oversized"] = True
        pr54["diff"] = "x" * (530 * 1024)
        self.gh_state.set_run_attempt(
            "9401", 1, status="in_progress", conclusion=None, head_sha=head_t4
        )

        provider_env = {
            "OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY,
            "REVIEWSENSEI_PROVIDER": "openai-compatible",
            "REVIEWSENSEI_MODEL": "gpt-4o-mini",
        }
        out_r1 = self.tmp_path / "outcome-54-r1.json"
        sum_r1 = self.tmp_path / "summary-54-r1.md"
        cwd_r1 = self.tmp_path / "cwd-54-r1"
        cwd_r1.mkdir()
        proc_r1 = subprocess.Popen(
            self._runner_argv(
                pr_number=54,
                operation_id=None,
                run_id=9401,
                run_attempt=1,
                head_sha=head_t4,
                outcome_path=out_r1,
                step_summary_path=sum_r1,
                analyze_fresh_pr=True,
                policy_root=policy_dir,
            ),
            cwd=str(cwd_r1),
            env=self._runner_env(run_id=9401, run_attempt=1, extra_env=provider_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        # Crash right on intent:v1 AFTER all ResultPartRecord + ResultManifestRecord comments landed.
        with self.gh_state.lock:
            self.gh_state.crash_hook = _CrashHook(
                method="POST",
                path=f"/repos/{REPO_FULL}/issues/54/comments",
                body_contains="reviewsensei:v6:intent:v1",
                runner=proc_r1,
            )
        rc_r1 = proc_r1.wait(timeout=60)
        stdout_r1 = proc_r1.stdout.read() if proc_r1.stdout else ""
        stderr_r1 = proc_r1.stderr.read() if proc_r1.stderr else ""
        if proc_r1.stdout:
            proc_r1.stdout.close()
        if proc_r1.stderr:
            proc_r1.stderr.close()
        self.assertEqual(rc_r1, -signal.SIGKILL, stderr_r1)
        with provider_state.lock:
            calls_after_r1 = provider_state.calls
            self.assertLessEqual(max(provider_state.request_sizes), 256 * 1024)
        self.assertGreaterEqual(calls_after_r1, 2)

        recs_54 = [
            rec
            for c in self.gh_state.prs[54]["comments"]
            for rec in extract_v6_record_markers(c["body"], strict=True)
        ]
        parts_54 = [r for r in recs_54 if isinstance(r, ResultPartRecord)]
        manifests_54 = [r for r in recs_54 if isinstance(r, ResultManifestRecord)]
        self.assertGreaterEqual(len(parts_54), 2)
        self.assertEqual(len(manifests_54), 1)
        self.assertEqual(len(self.gh_state.prs[54]["reviews"]), 0)

        # Run 2: cold successor recovers partitioned manifest+parts with ZERO new model calls and publishes review!
        self.gh_state.set_run_attempt(
            "9401", 1, status="completed", conclusion="failure", head_sha=head_t4
        )
        self.gh_state.set_run_attempt(
            "9402", 1, status="in_progress", conclusion=None, head_sha=head_t4
        )
        out_r2 = self.tmp_path / "outcome-54-r2.json"
        sum_r2 = self.tmp_path / "summary-54-r2.md"
        cwd_r2 = self.tmp_path / "cwd-54-r2"
        cwd_r2.mkdir()
        res_r2 = subprocess.run(
            self._runner_argv(
                pr_number=54,
                operation_id=None,
                run_id=9402,
                run_attempt=1,
                head_sha=head_t4,
                outcome_path=out_r2,
                step_summary_path=sum_r2,
                analyze_fresh_pr=True,
                policy_root=policy_dir,
            ),
            cwd=str(cwd_r2),
            env=self._runner_env(run_id=9402, run_attempt=1, extra_env=provider_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res_r2.returncode, 0, res_r2.stderr + res_r2.stdout)
        parsed_r2 = json.loads(out_r2.read_text(encoding="utf-8"))
        self.assertEqual(parsed_r2["status"], "completed")
        self.assertEqual(parsed_r2["coordinator_state"], "IDLE")
        self.assertEqual(parsed_r2["model_calls_started"], 0)
        self._assert_coordinator_slot_state(
            pr_number=54, run_id=9402, expected_state="IDLE"
        )
        with provider_state.lock:
            self.assertEqual(provider_state.calls, calls_after_r1)
        self.assertEqual(len(self.gh_state.prs[54]["reviews"]), 1)

        # Sub-test: Orphan result-part:v1 without result-manifest:v1 fails closed to HOLD (0 model calls)
        pr55 = self.gh_state.ensure_pr(55, head_sha=head_t4, base_sha=base_sha)
        pr55["merge_base_sha"] = merge_base_sha
        for c in self.gh_state.prs[54]["comments"]:
            recs = extract_v6_record_markers(c["body"], strict=True)
            final_parts = [
                r
                for r in recs
                if isinstance(r, ResultPartRecord)
                and r.record_id.startswith("result-part:")
            ]
            if final_parts:
                # Re-point operation_id for PR 55's operation_id so orphan part matches PR 55
                part = final_parts[0]
                orphan_part = ResultPartRecord(
                    record_id=part.record_id.replace(":54:", ":55:"),
                    operation_id=f"v6:{REPO_ID}:55:{head_t4[:12]}:pr_review_publish",
                    pr_head_sha=part.pr_head_sha,
                    payload_sha256=part.payload_sha256,
                    part_index=part.part_index,
                    part_count=part.part_count,
                    part_sha256=part.part_sha256,
                    part_payload=part.part_payload,
                )
                self.gh_state.add_app_comment(55, format_v6_record_marker(orphan_part))
                break
        self.gh_state.set_run_attempt(
            "9501", 1, status="in_progress", conclusion=None, head_sha=head_t4
        )
        out_55 = self.tmp_path / "outcome-55.json"
        sum_55 = self.tmp_path / "summary-55.md"
        cwd_55 = self.tmp_path / "cwd-55"
        cwd_55.mkdir()
        res_55 = subprocess.run(
            self._runner_argv(
                pr_number=55,
                operation_id=None,
                run_id=9501,
                run_attempt=1,
                head_sha=head_t4,
                outcome_path=out_55,
                step_summary_path=sum_55,
                analyze_fresh_pr=True,
                policy_root=policy_dir,
            ),
            cwd=str(cwd_55),
            env=self._runner_env(run_id=9501, run_attempt=1, extra_env=provider_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res_55.returncode, 1)
        parsed_55 = json.loads(out_55.read_text(encoding="utf-8"))
        self.assertEqual(parsed_55["status"], "hold")
        self.assertEqual(
            parsed_55["diagnostic"], "incomplete_partitioned_result_missing_manifest"
        )
        self.assertEqual(parsed_55["model_calls_started"], 0)
        with provider_state.lock:
            self.assertEqual(provider_state.calls, calls_after_r1)

        # Sub-test: When Compare page=1 >512 KiB AND page=2 returns 500, git_commit LCA resolves diverged merge_base_sha != base_sha.
        head_59 = "9a" * 20
        mid_commit = "c" * 40
        older_commit = "f" * 40
        with self.gh_state.lock:
            self.gh_state.commits[base_sha] = [merge_base_sha]
            self.gh_state.commits[head_59] = [mid_commit]
            self.gh_state.commits[mid_commit] = [merge_base_sha]
            self.gh_state.commits[merge_base_sha] = [older_commit]
            self.gh_state.commits[older_commit] = []
            self.gh_state.trees[(head_59, True)] = {
                "sha": head_59,
                "truncated": True,
                "tree": [],
            }
            self.gh_state.trees[(head_59, False)] = self.gh_state.trees[
                (head_t4, False)
            ]
        pr59 = self.gh_state.ensure_pr(59, head_sha=head_59, base_sha=base_sha)
        pr59["merge_base_sha"] = merge_base_sha
        pr59["compare_json_oversized"] = True
        pr59["compare_page2_status"] = 500
        pr59["diff"] = "x" * (530 * 1024)
        self.gh_state.set_run_attempt(
            "9502", 1, status="in_progress", conclusion=None, head_sha=head_59
        )
        out_59 = self.tmp_path / "outcome-59.json"
        sum_59 = self.tmp_path / "summary-59.md"
        cwd_59 = self.tmp_path / "cwd-59"
        cwd_59.mkdir()
        res_59 = subprocess.run(
            self._runner_argv(
                pr_number=59,
                operation_id=None,
                run_id=9502,
                run_attempt=1,
                head_sha=head_59,
                outcome_path=out_59,
                step_summary_path=sum_59,
                analyze_fresh_pr=True,
                policy_root=policy_dir,
            ),
            cwd=str(cwd_59),
            env=self._runner_env(run_id=9502, run_attempt=1, extra_env=provider_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res_59.returncode, 0, res_59.stderr + res_59.stdout)
        parsed_59 = json.loads(out_59.read_text(encoding="utf-8"))
        self.assertEqual(parsed_59["status"], "completed")
        self.assertEqual(parsed_59["coordinator_state"], "IDLE")
        self._assert_coordinator_slot_state(
            pr_number=59, run_id=9502, expected_state="IDLE"
        )
        with self.gh_state.lock:
            self.assertIn(
                ("GET", f"/repos/{REPO_FULL}/git/commits/{head_59}"),
                self.gh_state.requests_log,
            )

        self._assert_no_secret_leaks(
            self.worker_log,
            stdout_r1,
            stderr_r1,
            out_r1,
            sum_r1,
            res_r2.stdout,
            res_r2.stderr,
            out_r2,
            sum_r2,
            res_55.stdout,
            res_55.stderr,
            out_55,
            sum_55,
            res_59.stdout,
            res_59.stderr,
            out_59,
            sum_59,
        )

    def test_trusted_writes_off_analysis_and_disabled_automatic_policy(self) -> None:
        """The installed CLI analyzes on read-only admission; disabled automatic review performs no API calls."""

        provider_state, provider_port = self._start_mock_provider()
        policy_writes_off = self._write_trusted_policy(
            "policy-writes-off", provider_port, writes=False, automatic_reviews=True
        )
        policy_auto_off = self._write_trusted_policy(
            "policy-auto-off", provider_port, writes=True, automatic_reviews=False
        )
        self.gh_state.ensure_pr(56, head_sha=HEAD_SHA)
        with self.gh_state.lock:
            req_before = len(self.gh_state.requests_log)
            mint_before = self.gh_state.runner_mint_count

        for tag, pol_dir, expected_diag in (
            ("w", policy_writes_off, None),
            ("a", policy_auto_off, "v6_policy_automatic_reviews_disabled"),
        ):
            out_p = self.tmp_path / f"outcome-56-{tag}.json"
            sum_p = self.tmp_path / f"summary-56-{tag}.md"
            cwd_p = self.tmp_path / f"cwd-56-{tag}"
            cwd_p.mkdir()
            event_args = []
            # Event planning (v6_workflow_event) does not consume provider keys;
            # OPENAI_COMPATIBLE_API_KEY is supplied only to the runner environment below.
            event_env: dict[str, str] = {}
            if expected_diag is None:
                event = cwd_p / "event.json"
                repository = {"full_name": REPO_FULL, "id": REPO_ID, "fork": False}
                event.write_text(
                    json.dumps(
                        {
                            "action": "opened",
                            "repository": repository,
                            "pull_request": {
                                "number": 56,
                                "head": {"sha": HEAD_SHA, "repo": repository},
                            },
                        }
                    )
                )
                event_args = ["--workflow-event-path", str(event)]
                event_env.update(
                    {
                        "GITHUB_REPOSITORY": REPO_FULL,
                        "GITHUB_REPOSITORY_ID": str(REPO_ID),
                        "GITHUB_EVENT_NAME": "pull_request",
                        "GITHUB_REF": "refs/pull/56/merge",
                    }
                )
                plan_file = cwd_p / "plan.outputs"
                plan_env = {
                    **event_env,
                    "GITHUB_TOKEN": WF_READ_TOKEN,
                    "GITHUB_API_URL": f"https://127.0.0.1:{self.gh_port}",
                    "SSL_CERT_FILE": str(self.ca_pem),
                    "GITHUB_EVENT_PATH": str(event),
                    "EVENT_KIND": "pull_request",
                    "REPOSITORY": REPO_FULL,
                    "REPOSITORY_ID": str(REPO_ID),
                    "PULL_REQUEST": "56",
                    "HEAD_SHA": HEAD_SHA,
                    "POLICY_ROOT": str(pol_dir),
                    "GITHUB_OUTPUT": str(plan_file),
                }
                subprocess.run(
                    [
                        self.venv_python,
                        "-I",
                        "-m",
                        "review_sensei_github.v6_workflow_event",
                    ],
                    cwd=cwd_p,
                    env=plan_env,
                    check=True,
                    timeout=30,
                )
                self.assertTrue(
                    plan_file.is_file(),
                    f"v6_workflow_event did not write GITHUB_OUTPUT file at {plan_file}",
                )
                plan: dict[str, str] = {}
                for raw_line in plan_file.read_text(encoding="utf-8").splitlines():
                    if not raw_line.strip():
                        continue
                    self.assertIn(
                        "=",
                        raw_line,
                        f"unexpected non-key=value line in {plan_file}: {raw_line!r}",
                    )
                    key, value = raw_line.split("=", 1)
                    plan[key] = value
                self.assertEqual(plan["enabled"], "true")
                self.assertEqual(plan["head_sha"], HEAD_SHA)
                self.assertEqual(plan["credential"], "OPENAI_COMPATIBLE_API_KEY")
                self.assertRegex(plan["plan_sha"], r"^[0-9a-f]{64}$")
                event_env["V6_EXPECTED_PLAN_SHA"] = plan["plan_sha"]
            res = subprocess.run(
                self._runner_argv(
                    pr_number=56,
                    operation_id=None,
                    run_id=9601,
                    head_sha=HEAD_SHA,
                    outcome_path=out_p,
                    step_summary_path=sum_p,
                    analyze_fresh_pr=True,
                    policy_root=pol_dir,
                )
                + event_args,
                cwd=str(cwd_p),
                env=self._runner_env(
                    run_id=9601,
                    pr_number=56,
                    extra_env={
                        **event_env,
                        "OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY,
                    },
                ),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            parsed = json.loads(out_p.read_text(encoding="utf-8"))
            self.assertEqual(parsed["diagnostic"], expected_diag)
            if expected_diag is None:
                self.assertEqual(parsed["status"], "analyzed")
                self.assertGreater(parsed["model_calls_started"], 0)
                self.assertIn(
                    f"ReviewSensei read-only review of `{HEAD_SHA}`",
                    sum_p.read_text(encoding="utf-8"),
                )
                with self.gh_state.lock:
                    for method, path in self.gh_state.requests_log[req_before:]:
                        if path.startswith("/repos/"):
                            self.assertEqual(method, "GET")
                    req_before = len(self.gh_state.requests_log)
            else:
                self.assertEqual(parsed["status"], "skipped")
                self.assertEqual(parsed["model_calls_started"], 0)

        with provider_state.lock:
            self.assertGreater(provider_state.calls, 0)
        with self.gh_state.lock:
            self.assertEqual(len(self.gh_state.requests_log), req_before)
            self.assertEqual(self.gh_state.runner_mint_count, mint_before)

    def test_mid_run_head_movement_blocks_publish_and_persists_non_submission(
        self,
    ) -> None:
        """Test 6: PR head_sha moves right after intent:v1 -> live recheck blocks stale review and persists pre_dispatch_terminal_abort."""

        provider_state, provider_port = self._start_mock_provider()
        policy_dir = self._write_trusted_policy("trusted-policy-t6", provider_port)
        self.gh_state.ensure_pr(57, head_sha=HEAD_SHA)
        self.gh_state.prs[57]["analysis_head_sha"] = HEAD_SHA
        self.gh_state.set_run_attempt("9701", 1, status="in_progress", conclusion=None)
        with self.gh_state.lock:
            self.gh_state.head_advance_after_comment_hook = (
                57,
                "reviewsensei:v6:intent:v1",
                HEAD_SHA_B,
            )

        out_p = self.tmp_path / "outcome-57.json"
        sum_p = self.tmp_path / "summary-57.md"
        cwd_p = self.tmp_path / "cwd-57"
        cwd_p.mkdir()
        provider_env = {
            "OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY,
            "REVIEWSENSEI_PROVIDER": "openai-compatible",
            "REVIEWSENSEI_MODEL": "gpt-4o-mini",
        }
        res = subprocess.run(
            self._runner_argv(
                pr_number=57,
                operation_id=None,
                run_id=9701,
                head_sha=HEAD_SHA,
                outcome_path=out_p,
                step_summary_path=sum_p,
                analyze_fresh_pr=True,
                policy_root=policy_dir,
            ),
            cwd=str(cwd_p),
            env=self._runner_env(run_id=9701, extra_env=provider_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res.returncode, 1)
        parsed = json.loads(out_p.read_text(encoding="utf-8"))
        self.assertEqual(parsed["status"], "hold")
        self.assertEqual(parsed["diagnostic"], "v6_pr_head_mismatch")
        self.assertEqual(len(self.gh_state.prs[57]["reviews"]), 0)
        self._assert_no_secret_leaks(
            self.worker_log, res.stdout, res.stderr, out_p, sum_p
        )

    def test_adaptive_pagination_and_413_size_refused(self) -> None:
        """Complete a large comment page and large blobs before recording the refused review POST."""

        provider_state, provider_port = self._start_mock_provider()
        policy_dir = self._write_trusted_policy("trusted-policy-t7", provider_port)
        provider_state.expected_diff_line = "+# reviewed large blob tail"
        pr = self.gh_state.ensure_pr(58, head_sha=HEAD_SHA)
        for idx in range(52):
            self.gh_state.add_app_comment(58, f"conversation-{idx} " + ("n" * 11800))
        with self.gh_state.lock:
            # Only a small line change needs review, but each immutable file is
            # individually larger than the former transport ceiling.
            common = b"# unchanged documentation line\n" * 20_000
            for sha in (BASE_SHA, HEAD_SHA):
                entry = self.gh_state.trees[(sha, True)]["tree"][0]
                tail = b"# reviewed large blob tail\n" if sha == HEAD_SHA else b""
                entry["sha"] = self.gh_state.store_blob(
                    self.gh_state.blobs[entry["sha"]] + common + tail
                )
            pr["compare_json_oversized"] = True
            self.gh_state.reject_review_status[58] = (
                413,
                {"message": "Review payload too large"},
            )
        self.gh_state.set_run_attempt("9801", 1, status="in_progress", conclusion=None)

        out_p = self.tmp_path / "outcome-58.json"
        sum_p = self.tmp_path / "summary-58.md"
        cwd_p = self.tmp_path / "cwd-58"
        cwd_p.mkdir()
        provider_env = {
            "OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY,
            "REVIEWSENSEI_PROVIDER": "openai-compatible",
            "REVIEWSENSEI_MODEL": "gpt-4o-mini",
        }
        res = subprocess.run(
            self._runner_argv(
                pr_number=58,
                operation_id=None,
                run_id=9801,
                head_sha=HEAD_SHA,
                outcome_path=out_p,
                step_summary_path=sum_p,
                analyze_fresh_pr=True,
                policy_root=policy_dir,
            ),
            cwd=str(cwd_p),
            env=self._runner_env(run_id=9801, extra_env=provider_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(res.returncode, 1)
        parsed = json.loads(out_p.read_text(encoding="utf-8"))
        self.assertEqual(parsed["status"], "hold")
        self.assertEqual(parsed["diagnostic"], "github_native_review_size_refused")
        self.assertTrue(
            provider_state.saw_expected_diff, "the changed tail did not reach review"
        )
        proofs = [
            rec
            for c in self.gh_state.prs[58]["comments"]
            for rec in extract_v6_record_markers(c["body"], strict=True)
            if isinstance(rec, NonSubmissionProofRecord)
        ]
        self.assertEqual(len(proofs), 1)
        self.assertEqual(proofs[0].diagnostic, "github_native_review_size_refused")
        self.assertEqual(len(self.gh_state.prs[58]["reviews"]), 0)
        self._assert_no_secret_leaks(
            self.worker_log, res.stdout, res.stderr, out_p, sum_p
        )

    def test_verified_pause_skips_before_mint_on_small_and_oversized_pages(
        self,
    ) -> None:
        provider, port = self._start_mock_provider()
        policy = self._write_trusted_policy("pause-policy", port)
        for pr_number, noise_count in ((61, 0), (62, 15), (63, 15)):
            with self.subTest(noise_count=noise_count):
                pr = self.gh_state.ensure_pr(pr_number)
                pr["incomplete_comment_page"] = pr_number == 63
                for _ in range(noise_count):
                    self.gh_state.add_app_comment(pr_number, "n" * 40_000)
                pause = MaintainerStateRecord(
                    record_id="pause-record",
                    operation_id="pause-command",
                    pr_head_sha=HEAD_SHA,
                    paused=True,
                    actor="maintainer",
                    updated_at=_iso_utc(),
                )
                self.gh_state.add_app_comment(pr_number, format_v6_record_marker(pause))
                outcome = self.tmp_path / f"pause-{pr_number}.json"
                run_id = 10_000 + pr_number
                result = subprocess.run(
                    self._runner_argv(
                        pr_number=pr_number,
                        operation_id=None,
                        run_id=run_id,
                        outcome_path=outcome,
                        step_summary_path=outcome.with_suffix(".md"),
                        analyze_fresh_pr=True,
                        policy_root=policy,
                    )
                    + ["--expected-app-id", str(APP_ID)],
                    cwd=self.tmp_path,
                    env=self._runner_env(
                        run_id=run_id,
                        extra_env={"OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY},
                    ),
                    capture_output=True,
                    text=True,
                )
                data = json.loads(outcome.read_text())
                if pr["incomplete_comment_page"]:
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(data["status"], "hold")
                    self.assertEqual(
                        data["diagnostic"], "v6_github_response_incomplete"
                    )
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(data["status"], "skipped")
                    self.assertEqual(data["diagnostic"], "v6_paused_by_maintainer")
                self.assertEqual(data["model_calls_started"], 0)
                self.assertEqual(provider.calls, 0)
                self.assertEqual(self.gh_state.runner_mint_count, 0)
                self.assertEqual(self.gh_state.prs[pr_number]["reviews"], [])

    def test_mismatched_workflow_identity_and_provenance_rejected(self) -> None:
        """Test 8: Mismatched workflow_sha / job_workflow_ref returns 403 (0 tokens) and provenance mismatches fail closed."""

        mismatched_sha = "0" * 40 if self.workflow_sha != "0" * 40 else "1" * 40
        mismatched_pilot_ref = _workflow_ref_for_sha(mismatched_sha)
        untrusted_ref = (
            f"{REPO_FULL}/.github/workflows/untrusted.yml@{self.workflow_sha}"
        )
        self.gh_state.ensure_pr(60, head_sha=HEAD_SHA)
        self.gh_state.set_run_attempt("9901", 1, status="in_progress", conclusion=None)
        self.gh_state.set_run_attempt("9902", 1, status="in_progress", conclusion=None)

        with self.gh_state.lock:
            mints_before = self.gh_state.runner_mint_count

        for bad_run_id, oidc_sha, oidc_ref in (
            ("9901", mismatched_sha, mismatched_pilot_ref),
            ("9902", self.workflow_sha, untrusted_ref),
        ):
            bad_oidc = self.gh_state.issue_oidc_jwt(
                run_id=bad_run_id,
                run_attempt=1,
                workflow_sha=oidc_sha,
                job_workflow_ref=oidc_ref,
            )
            status, raw, body = self._post_worker(
                "/github/v6/lease/acquire",
                {
                    "oidc_token": bad_oidc,
                    "pull_request": 60,
                    "head_sha": HEAD_SHA,
                    "capabilities": ["review_publish"],
                },
            )
            self.assertEqual(status, 403, raw)
            self.assertEqual(
                body["diagnostic"]["code"], "v6_lease_unauthorized_tuple", raw
            )
            self._assert_no_secret_leaks(raw, self.worker_log)

        findings_60 = self.tmp_path / "findings-pr60.json"
        findings_60.write_text(
            json.dumps(
                {
                    "findings": [
                        {
                            "path": "src/example.py",
                            "line": 5,
                            "body": "Check boundary.",
                        }
                    ],
                    "required_evidence_digests": [],
                }
            ),
            encoding="utf-8",
        )
        for idx, (run_id, runner_sha, runner_ref) in enumerate(
            (
                (9901, mismatched_sha, mismatched_pilot_ref),
                (9902, self.workflow_sha, untrusted_ref),
            ),
            start=1,
        ):
            out_60 = self.tmp_path / f"outcome-60-{idx}.json"
            sum_60 = self.tmp_path / f"summary-60-{idx}.md"
            cwd_60 = self.tmp_path / f"cwd-60-{idx}"
            cwd_60.mkdir()
            res = subprocess.run(
                self._runner_argv(
                    pr_number=60,
                    operation_id=f"op-mismatch-{idx}",
                    run_id=run_id,
                    workflow_sha=runner_sha,
                    outcome_path=out_60,
                    step_summary_path=sum_60,
                    initial_findings_path=findings_60,
                ),
                cwd=str(cwd_60),
                env=self._runner_env(
                    run_id=run_id,
                    workflow_sha=runner_sha,
                    job_workflow_ref=runner_ref,
                ),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(res.returncode, 1, res.stderr + res.stdout)
            parsed = json.loads(out_60.read_text(encoding="utf-8"))
            self.assertEqual(parsed["status"], "hold", parsed)
            self.assertEqual(
                parsed["diagnostic"], "v6_lease_unauthorized_tuple", parsed
            )
            self.assertEqual(parsed["model_calls_started"], 0)
            self._assert_no_secret_leaks(
                self.worker_log, res.stdout, res.stderr, out_60, sum_60
            )

        with self.gh_state.lock:
            self.assertEqual(self.gh_state.runner_mint_count, mints_before)
            self.assertEqual(len(self.gh_state.prs[60]["reviews"]), 0)

        # Provenance verification must fail closed on commit/wheel digest mismatches in stdout or $GITHUB_STEP_SUMMARY.
        wheel_dir = Path(self.provenance["wheel_dir"])
        install_stdout = str(self.provenance["install_stdout"])
        install_summary_text = Path(
            self.provenance["install_step_summary_path"]
        ).read_text(encoding="utf-8")
        first_whl_name, first_whl_digest = next(
            iter(sorted(self.provenance["wheel_sha256s"].items()))
        )
        tampered_digest = ("0" * 64) if first_whl_digest != ("0" * 64) else ("1" * 64)

        prov_tmp = self.tmp_path / "provenance-negatives"
        prov_tmp.mkdir()
        valid_summary = prov_tmp / "valid-summary.md"
        valid_summary.write_text(install_summary_text, encoding="utf-8")

        bad_stdout_commit = install_stdout.replace(
            f"review_sensei_v6_workflow_commit={self.workflow_sha}",
            f"review_sensei_v6_workflow_commit={mismatched_sha}",
        )
        bad_summary_commit = prov_tmp / "bad-commit-summary.md"
        bad_summary_commit.write_text(
            install_summary_text.replace(
                f"review_sensei_v6_workflow_commit={self.workflow_sha}",
                f"review_sensei_v6_workflow_commit={mismatched_sha}",
            ),
            encoding="utf-8",
        )
        bad_stdout_digest = install_stdout.replace(
            f"review_sensei_v6_wheel_sha256 {first_whl_name} {first_whl_digest}",
            f"review_sensei_v6_wheel_sha256 {first_whl_name} {tampered_digest}",
        )
        bad_summary_digest = prov_tmp / "bad-digest-summary.md"
        bad_summary_digest.write_text(
            install_summary_text.replace(
                f"review_sensei_v6_wheel_sha256 {first_whl_name} {first_whl_digest}",
                f"review_sensei_v6_wheel_sha256 {first_whl_name} {tampered_digest}",
            ),
            encoding="utf-8",
        )
        missing_summary = prov_tmp / "does-not-exist.md"

        for label, stdout_candidate, summary_candidate in (
            ("stdout_commit_mismatch", bad_stdout_commit, valid_summary),
            ("summary_commit_mismatch", install_stdout, bad_summary_commit),
            ("stdout_wheel_digest_mismatch", bad_stdout_digest, valid_summary),
            ("summary_wheel_digest_mismatch", install_stdout, bad_summary_digest),
            ("missing_step_summary", install_stdout, missing_summary),
        ):
            with self.subTest(case=label):
                with self.assertRaises(RuntimeError):
                    _verify_install_provenance(
                        expected_commit_sha=self.workflow_sha,
                        wheel_dir=wheel_dir,
                        stdout_text=stdout_candidate,
                        step_summary_path=summary_candidate,
                    )

    def test_generation_two_active_crash_and_continuity_hold_recovery(self) -> None:
        """Exercise real Worker + wheel runner for Gen >= 2 ACTIVE crash drain and continuity HOLD recovery."""
        provider_state, provider_port = self._start_mock_provider()
        policy_dir = self._write_trusted_policy(
            "trusted-policy-gen2-continuity", provider_port
        )
        provider_env = {
            "OPENAI_COMPATIBLE_API_KEY": PROVIDER_API_KEY,
            "REVIEWSENSEI_PROVIDER": "openai-compatible",
            "REVIEWSENSEI_MODEL": "gpt-4o-mini",
        }

        # Part 1: Gen 1 settles cleanly with owner1; Gen 2 crashes in ACTIVE after
        # posting owner2; Gen 3 drains crashed Gen 2 via inherited owner1 without HOLD.
        pr_61 = self.gh_state.ensure_pr(61, head_sha=HEAD_SHA)
        pr_61["user"] = {"type": "User", "id": 100, "login": "octocat"}
        gen1_report = self._push_review(61, HEAD_SHA, 9951, policy_dir)
        self.assertEqual(gen1_report["generation"], 1)
        slot_61_after_g1 = self._assert_coordinator_slot_state(
            pr_number=61, run_id=9951, expected_state="IDLE"
        )
        self.assertIsNotNone(slot_61_after_g1["owner_comment_id"])

        with self.gh_state.lock:
            pr_61["head_sha"] = HEAD_SHA_B
            head_b_blob = self.gh_state.store_blob(
                b"def pick(items, idx):\n    # check index bounds\n    return items[idx]\n"
            )
            self.gh_state.trees[(HEAD_SHA_B, True)] = {
                "sha": HEAD_SHA_B,
                "truncated": False,
                "tree": [
                    {
                        "path": "src/app.py",
                        "type": "blob",
                        "sha": head_b_blob,
                        "mode": "100644",
                    }
                ],
            }
            self.gh_state.commits[HEAD_SHA_B] = [BASE_SHA]

        job_61_r2 = self.tmp_path / "job-61-r2"
        job_61_r2.mkdir()
        args_61_r2, base_env_61_r2 = self._push_review_command(
            61, HEAD_SHA_B, 9952, policy_dir, job_61_r2
        )
        env_61_r2 = {**base_env_61_r2, **provider_env}
        proc_61_r2 = subprocess.Popen(
            args_61_r2,
            cwd=str(job_61_r2),
            env=env_61_r2,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        with self.gh_state.lock:
            self.gh_state.crash_hook = _CrashHook(
                method="POST",
                path=f"/repos/{REPO_FULL}/issues/61/comments",
                body_contains="reviewsensei:v6:owner:v1",
                runner=proc_61_r2,
                after_review_accept=True,
            )
        rc_61_r2 = proc_61_r2.wait(timeout=30)
        if proc_61_r2.stdout:
            proc_61_r2.stdout.close()
        if proc_61_r2.stderr:
            proc_61_r2.stderr.close()
        self.assertEqual(rc_61_r2, -signal.SIGKILL)
        self.assertTrue(self.gh_state.crash_hook.triggered)
        gen2_token_61 = self.gh_state.runner_write_tokens[-1]
        self.gh_state.set_run_attempt(
            "9952", 1, status="completed", conclusion="failure", head_sha=HEAD_SHA_B
        )
        slot_61_crashed = self._assert_coordinator_slot_state(
            pr_number=61, run_id=9952, expected_state="ACTIVE"
        )
        self.assertEqual(slot_61_crashed["generation"], 2)
        self.assertEqual(
            slot_61_crashed["owner_comment_id"], slot_61_after_g1["owner_comment_id"]
        )
        with self.gh_state.lock:
            pr_61_owner_ids = [
                int(c["id"])
                for c in pr_61["comments"]
                if "reviewsensei:v6:owner:v1" in c["body"]
            ]
        self.assertEqual(len(pr_61_owner_ids), 2, pr_61_owner_ids)
        self.assertEqual(pr_61_owner_ids[0], slot_61_after_g1["owner_comment_id"])
        self.assertGreater(pr_61_owner_ids[1], slot_61_after_g1["owner_comment_id"])

        # Gen 3 must drain Gen 2 via inherited owner1, reconcile Gen 2 -> IDLE, and complete.
        gen3_report = self._push_review(61, HEAD_SHA_B, 9953, policy_dir)
        self.assertEqual(gen3_report["status"], "completed", gen3_report)
        self.assertEqual(gen3_report["coordinator_state"], "IDLE", gen3_report)
        self.assertEqual(gen3_report["generation"], 3, gen3_report)
        self.assertIn(gen2_token_61, self.gh_state.revoked_tokens)
        self._assert_coordinator_slot_state(
            pr_number=61, run_id=9953, expected_state="IDLE"
        )

        # Part 2: Forced v6_lease_slot_continuity_unproved HOLD with unrevoked escrow
        # recovers via @reviewsensei rescan using attested Gen 2 owner:v1.
        pr_62 = self.gh_state.ensure_pr(62, head_sha=HEAD_SHA)
        pr_62["user"] = {"type": "User", "id": 100, "login": "octocat"}
        gen1_62 = self._push_review(62, HEAD_SHA, 9961, policy_dir)
        self.assertEqual(gen1_62["generation"], 1)
        slot_62_after_g1 = self._assert_coordinator_slot_state(
            pr_number=62, run_id=9961, expected_state="IDLE"
        )

        with self.gh_state.lock:
            pr_62["head_sha"] = HEAD_SHA_B
        job_62_r2 = self.tmp_path / "job-62-r2"
        job_62_r2.mkdir()
        args_62_r2, base_env_62_r2 = self._push_review_command(
            62, HEAD_SHA_B, 9962, policy_dir, job_62_r2
        )
        env_62_r2 = {**base_env_62_r2, **provider_env}
        proc_62_r2 = subprocess.Popen(
            args_62_r2,
            cwd=str(job_62_r2),
            env=env_62_r2,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        with self.gh_state.lock:
            self.gh_state.crash_hook = _CrashHook(
                method="POST",
                path=f"/repos/{REPO_FULL}/issues/62/comments",
                body_contains="reviewsensei:v6:owner:v1",
                runner=proc_62_r2,
                after_review_accept=True,
            )
        rc_62_r2 = proc_62_r2.wait(timeout=30)
        if proc_62_r2.stdout:
            proc_62_r2.stdout.close()
        if proc_62_r2.stderr:
            proc_62_r2.stderr.close()
        self.assertEqual(rc_62_r2, -signal.SIGKILL)
        self.assertTrue(self.gh_state.crash_hook.triggered)
        gen2_token_62 = self.gh_state.runner_write_tokens[-1]
        self.assertNotIn(gen2_token_62, self.gh_state.revoked_tokens)
        self.gh_state.set_run_attempt(
            "9962", 1, status="completed", conclusion="failure", head_sha=HEAD_SHA_B
        )
        slot_62_g2 = self._assert_coordinator_slot_state(
            pr_number=62, run_id=9962, expected_state="ACTIVE"
        )
        self.assertEqual(slot_62_g2["generation"], 2)
        self.assertEqual(
            slot_62_g2["owner_comment_id"], slot_62_after_g1["owner_comment_id"]
        )
        with self.gh_state.lock:
            pr_62_owner_ids = [
                int(c["id"])
                for c in pr_62["comments"]
                if "reviewsensei:v6:owner:v1" in c["body"]
            ]
        self.assertEqual(len(pr_62_owner_ids), 2, pr_62_owner_ids)
        self.assertEqual(pr_62_owner_ids[0], slot_62_after_g1["owner_comment_id"])
        gen2_62_owner_cid = pr_62_owner_ids[1]
        self.assertGreater(gen2_62_owner_cid, slot_62_after_g1["owner_comment_id"])

        # Force DO into HOLD(v6_lease_slot_continuity_unproved) with token_cleared=False
        # by draining with a guaranteed-nonexistent predecessor anchor comment ID.
        nonexistent_anchor_id = (
            max((int(c["id"]) for c in pr_62["comments"]), default=0) + 1000
        )
        drain_code, _drain_raw, drain_body = self._post_worker(
            "/github/v6/lease/drain",
            {
                "oidc_token": self.gh_state.issue_oidc_jwt(
                    run_id="9969", run_attempt=1
                ),
                "slot_key": slot_62_g2["slot_key"],
                "expected_generation": 2,
                "expected_lease_epoch": slot_62_g2["lease_epoch"],
                "predecessor_anchor_comment_id": nonexistent_anchor_id,
            },
        )
        self.assertEqual(drain_code, 409)
        self.assertEqual(
            drain_body["diagnostic"]["code"], "v6_lease_slot_continuity_unproved"
        )
        slot_62_held = self._assert_coordinator_slot_state(
            pr_number=62, run_id=9963, expected_state="HOLD"
        )
        self.assertEqual(
            slot_62_held["last_reason_code"], "v6_lease_slot_continuity_unproved"
        )
        self.assertFalse(slot_62_held["token_cleared"])
        self.assertEqual(
            slot_62_held["owner_comment_id"], slot_62_after_g1["owner_comment_id"]
        )

        rescan_ts = _iso_utc()
        with self.gh_state.lock:
            self.gh_state.next_comment_id += 1
            rescan_cid = self.gh_state.next_comment_id
            rescan_comment = {
                "id": rescan_cid,
                "body": f"@reviewsensei rescan commit {HEAD_SHA_B[:12]}",
                "issue_url": f"https://127.0.0.1:{self.gh_port}/repos/{REPO_FULL}/issues/62",
                "html_url": f"https://github.com/{REPO_FULL}/pull/62#issuecomment-{rescan_cid}",
                "user": {"type": "User", "id": 100, "login": "octocat"},
                "author_association": "OWNER",
                "created_at": rescan_ts,
                "updated_at": rescan_ts,
            }
            pr_62["comments"].append(rescan_comment)
            self.gh_state.maintainer_dispatch_runs.add("9963")
        self.gh_state.set_run_attempt(
            "9963", 1, status="in_progress", conclusion=None, head_sha=HEAD_SHA_B
        )
        rescan_event_path = self.tmp_path / "event-rescan-62.json"
        rescan_event_path.write_text(
            json.dumps(
                {
                    "action": "created",
                    "repository": {
                        "id": REPO_ID,
                        "full_name": REPO_FULL,
                        "fork": False,
                        "default_branch": "main",
                    },
                    "sender": {"id": 100, "login": "octocat", "type": "User"},
                    "issue": {"number": 62, "pull_request": {}},
                    "comment": rescan_comment,
                }
            ),
            encoding="utf-8",
        )
        out_62_r3 = self.tmp_path / "outcome-62-r3.json"
        sum_62_r3 = self.tmp_path / "summary-62-r3.md"
        rescan_cmd = self._runner_argv(
            pr_number=62,
            operation_id=None,
            run_id=9963,
            run_attempt=1,
            head_sha=HEAD_SHA_B,
            outcome_path=out_62_r3,
            step_summary_path=sum_62_r3,
            analyze_fresh_pr=True,
            policy_root=policy_dir,
            expected_bot_login=None,
        ) + [
            "--event",
            "issue_comment",
            "--workflow-event-path",
            str(rescan_event_path),
        ]
        with self.gh_state.lock:
            req_before_rescan = len(self.gh_state.requests_log)
        log_offset_before_rescan = (
            self.worker_log.stat().st_size if self.worker_log.exists() else 0
        )
        rescan_proc = subprocess.run(
            rescan_cmd,
            cwd=str(self.tmp_path),
            env=self._runner_env(
                run_id=9963,
                run_attempt=1,
                pr_number=62,
                extra_env={
                    **provider_env,
                    "GITHUB_REF": "refs/heads/main",
                    "GITHUB_EVENT_NAME": "issue_comment",
                    "GITHUB_REPOSITORY": REPO_FULL,
                    "GITHUB_REPOSITORY_ID": str(REPO_ID),
                    "GITHUB_ACTOR": "octocat",
                    "GITHUB_ACTOR_ID": "100",
                    "GITHUB_TRIGGERING_ACTOR": "octocat",
                },
            ),
            capture_output=True,
            text=True,
            timeout=55,
        )
        self.assertEqual(
            rescan_proc.returncode, 0, rescan_proc.stderr + rescan_proc.stdout
        )
        parsed_62_r3 = json.loads(out_62_r3.read_text(encoding="utf-8"))
        self.assertEqual(parsed_62_r3["status"], "completed", parsed_62_r3)
        self.assertEqual(parsed_62_r3["coordinator_state"], "IDLE", parsed_62_r3)
        self.assertEqual(parsed_62_r3["generation"], 3, parsed_62_r3)
        self.assertIn(gen2_token_62, self.gh_state.revoked_tokens)
        with self.gh_state.lock:
            rescan_requests = list(self.gh_state.requests_log[req_before_rescan:])
        self.assertIn(
            ("GET", f"/repos/{REPO_FULL}/issues/comments/{gen2_62_owner_cid}"),
            rescan_requests,
        )
        new_worker_log = self.worker_log.read_bytes()[log_offset_before_rescan:].decode(
            "utf-8", errors="replace"
        )
        resolve_hold_events = [
            json.loads(line.split("v6_coordinator_event ", 1)[1])
            for line in new_worker_log.splitlines()
            if "v6_coordinator_event " in line
        ]
        resolve_hold_events = [
            evt
            for evt in resolve_hold_events
            if evt.get("route") == "/github/v6/lease/resolve-hold"
            and evt.get("slot_key") == slot_62_g2["slot_key"]
        ]
        self.assertTrue(
            any(
                evt.get("outcome") == "success"
                and evt.get("state") == "RECONCILING"
                and evt.get("generation") == 2
                for evt in resolve_hold_events
            ),
            resolve_hold_events,
        )
        self._assert_coordinator_slot_state(
            pr_number=62, run_id=9963, expected_state="IDLE"
        )
        self._assert_no_secret_leaks(
            self.worker_log,
            rescan_proc.stdout,
            rescan_proc.stderr,
            out_62_r3,
            sum_62_r3,
        )


if __name__ == "__main__":
    unittest.main()
