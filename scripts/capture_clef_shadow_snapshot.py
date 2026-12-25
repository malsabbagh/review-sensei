"""Capture a read-only, pre-decision shadow snapshot bundle for detached Clef replay.

Never posts GitHub comments, reviews, or check runs, never writes raw provider
responses or secrets, and strictly refuses post-decision primary results where
``decision_pass`` is non-null.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

from review_sensei_github.v6_fresh_analysis import v6_provider_settings
from review_sensei_github.v6_recovery_ledger import (
    CompletionReceiptRecord,
    WriteIntentRecord,
    extract_v6_record_markers,
    format_v6_record_marker,
)

from review_sensei.configuration import ProductConfiguration, parse_configuration_text
from review_sensei.decision_configuration import DecisionConfiguration
from review_sensei.decision_provider import canonical, digest, sha256
from review_sensei.hosted import plan_hosted_execution
from review_sensei.models import ReviewRequest, ReviewResult
from review_sensei.outcomes import ResourceBudget
from review_sensei.providers.registry import default_registry
from review_sensei.review_decision_contract import strict_json
from review_sensei.service import ReviewService

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts import replay_clef_shadow  # noqa: E402

CREDENTIAL_VARS = replay_clef_shadow.CREDENTIAL_VARS
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

_MAX_CONFIG_BYTES = 131_072
_MAX_DIFF_BYTES = 8_388_608
_MAX_PRIMARY_BYTES = 8_388_608
_MAX_COMMENT_BYTES = 1_048_576
_MAX_COMMENTS_JSON_BYTES = 16_777_216
_MAX_NATIVE_GATES_BYTES = 1_048_576
_MAX_GH_TIMEOUT_SECONDS = 60


class CaptureError(ValueError):
    """Fail-closed error with safe, non-sensitive diagnostic text."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CaptureError(message)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _normalize_lf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _read_bounded_bytes(path: Path, *, maximum: int, label: str) -> bytes:
    _require(not path.is_symlink(), f"{label} must not be a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise CaptureError(f"{label} could not be opened") from exc
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode), f"{label} must be a regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(maximum + 1)
    except OSError as exc:
        raise CaptureError(f"{label} could not be read") from exc
    finally:
        os.close(fd)
    _require(len(data) <= maximum, f"{label} exceeds size limit")
    return data


def _read_bounded_utf8_no_symlink(path: Path, *, maximum: int, label: str) -> str:
    raw = _read_bounded_bytes(path, maximum=maximum, label=label)
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CaptureError(f"{label} must be valid UTF-8") from exc


def _is_inside_git_checkout(path: Path) -> bool:
    resolved = path.resolve()
    if resolved == _REPO_ROOT or resolved.is_relative_to(_REPO_ROOT):
        return True
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            return True
    return False


def _prepare_output_dir(output_dir: Path) -> Path:
    _require(not output_dir.is_symlink(), "output directory must not be a symlink")
    resolved = output_dir.resolve()
    _require(
        not _is_inside_git_checkout(resolved),
        "output directory must be outside any repository checkout",
    )
    if output_dir.exists():
        _require(output_dir.is_dir(), "output path must be a directory")
    else:
        output_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(output_dir, 0o700)
    _require(not output_dir.is_symlink(), "output directory must not be a symlink")
    _require(
        not _is_inside_git_checkout(output_dir.resolve()),
        "output directory must be outside any repository checkout",
    )
    return output_dir


def _write_private_bytes(path: Path, data: bytes) -> str:
    _require(not path.is_symlink(), f"refusing to write symlink target {path.name}")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise CaptureError(f"failed to open {path.name} for writing") from exc
    has_fchmod = hasattr(os, "fchmod")
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode), f"{path.name} must be a regular file")
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
        if has_fchmod:
            os.fchmod(fd, 0o600)
    except OSError as exc:
        raise CaptureError(f"failed to write {path.name}") from exc
    finally:
        os.close(fd)
    if not has_fchmod:
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            raise CaptureError(f"failed to set permissions on {path.name}") from exc
    return _sha256_bytes(data)


def _gh_api_get(
    endpoint: str,
    *,
    accept: str | None = None,
    paginate: bool = False,
    maximum: int,
) -> bytes:
    command = ["gh", "api", "--method", "GET"]
    if accept is not None:
        command.extend(["-H", f"Accept: {accept}"])
    if paginate:
        command.extend(["--paginate", "--slurp"])
    command.append(endpoint)
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=False,
            check=False,
            timeout=_MAX_GH_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CaptureError("read-only GitHub fetch failed") from exc
    _require(proc.returncode == 0, "read-only GitHub fetch returned non-zero status")
    data = proc.stdout
    _require(len(data) <= maximum, "read-only GitHub response exceeds size limit")
    return data


def _fetch_pr_base_sha(
    repo: str,
    pr: int,
    head_sha: str,
    *,
    expected_base_sha: str | None = None,
) -> str:
    raw = _gh_api_get(f"repos/{repo}/pulls/{pr}", maximum=_MAX_COMMENT_BYTES)
    try:
        payload = strict_json(raw.decode("utf-8", errors="strict"))
    except Exception as exc:
        raise CaptureError("PR metadata response is invalid JSON") from exc
    _require(isinstance(payload, dict), "PR metadata must be a JSON object")
    head = payload.get("head")
    base = payload.get("base")
    _require(isinstance(head, dict) and isinstance(base, dict), "PR refs missing")
    _require(head.get("sha") == head_sha, "PR head SHA does not match pinned head_sha")
    base_sha = base.get("sha")
    _require(
        isinstance(base_sha, str) and bool(_SHA1_RE.fullmatch(base_sha)),
        "PR base SHA is invalid",
    )
    if expected_base_sha is not None:
        _require(
            base_sha == expected_base_sha,
            "PR base SHA does not match pinned base_sha",
        )
    return base_sha


def _fetch_pr_diff(repo: str, pr: int) -> str:
    raw = _gh_api_get(
        f"repos/{repo}/pulls/{pr}",
        accept="application/vnd.github.v3.diff",
        maximum=_MAX_DIFF_BYTES,
    )
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CaptureError("PR diff must be valid UTF-8") from exc


def _fetch_pr_comment_bodies(repo: str, pr: int) -> list[str]:
    raw = _gh_api_get(
        f"repos/{repo}/issues/{pr}/comments?per_page=100",
        paginate=True,
        maximum=_MAX_COMMENTS_JSON_BYTES,
    )
    try:
        pages = strict_json(raw.decode("utf-8", errors="strict"))
    except Exception as exc:
        raise CaptureError("PR comments response is invalid JSON") from exc
    _require(isinstance(pages, list), "PR comments response must be a JSON array")
    bodies: list[str] = []
    for page in pages:
        _require(isinstance(page, list), "PR comments page must be a JSON array")
        for item in page:
            if isinstance(item, dict) and isinstance(item.get("body"), str):
                bodies.append(item["body"])
    return bodies


def _validate_configuration(config_bytes: bytes) -> ProductConfiguration:
    try:
        config_text = config_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CaptureError("config must be valid UTF-8") from exc
    _require(
        not (
            os.environ.get("REVIEWSENSEI_PROVIDER")
            or os.environ.get("REVIEWSENSEI_MODEL")
        ),
        "environment route overrides are forbidden during shadow capture",
    )
    try:
        configuration = parse_configuration_text(config_text)
    except Exception as exc:
        raise CaptureError("shadow configuration is invalid") from exc
    _require(
        configuration.decision.enabled
        and configuration.decision.verdict_mode == "shadow",
        "configuration must enable decision.verdict_mode=shadow",
    )
    _require(
        configuration.decision.api_key_env is None
        or configuration.decision.api_key_env in CREDENTIAL_VARS,
        "decision credential env var is not permitted",
    )
    try:
        plan_hosted_execution(configuration, environ={})
    except Exception as exc:
        raise CaptureError("configuration is not a supported hosted route") from exc
    return configuration


def _extract_matching_ledger_pair(
    *,
    intent_texts: list[str],
    receipt_texts: list[str],
    head_sha: str,
) -> tuple[WriteIntentRecord, CompletionReceiptRecord]:
    intents: list[WriteIntentRecord] = []
    for body in intent_texts:
        for record in extract_v6_record_markers(body, strict=False):
            if (
                isinstance(record, WriteIntentRecord)
                and record.effect_kind == "pr_review_publish"
                and record.pr_head_sha == head_sha
            ):
                intents.append(record)

    receipts: list[CompletionReceiptRecord] = []
    for body in receipt_texts:
        for record in extract_v6_record_markers(body, strict=False):
            if isinstance(record, CompletionReceiptRecord):
                receipts.append(record)

    pairs: dict[
        tuple[str, int, str], tuple[WriteIntentRecord, CompletionReceiptRecord]
    ] = {}
    for intent in intents:
        for receipt in receipts:
            if (
                intent.operation_id == receipt.operation_id
                and intent.writer_epoch == receipt.writer_epoch
                and intent.payload_sha256 == receipt.payload_sha256
            ):
                key = (intent.operation_id, intent.writer_epoch, intent.payload_sha256)
                pairs[key] = (intent, receipt)

    _require(
        len(pairs) == 1,
        "expected exactly one matching pr_review_publish intent/receipt pair for head_sha",
    )
    return next(iter(pairs.values()))


def _verify_primary_binding(
    primary: ReviewResult,
    *,
    repo: str,
    pr: int,
    base_sha: str,
    head_sha: str,
) -> None:
    """Verify pre-decision state and any transaction binding.

    When all inputs are supplied offline, ``base_sha`` is operator-pinned and
    cannot be cross-checked against GitHub without network access; any present
    ``primary.transaction`` must still match ``base_sha``, ``head_sha``,
    ``repository``, and ``pull_request``.
    """
    _require(
        primary.decision_pass is None,
        "primary result must be pre-decision (decision_pass must be null)",
    )
    if primary.transaction:
        _require(
            primary.transaction.base_sha == base_sha
            and primary.transaction.head_sha == head_sha
            and primary.transaction.repository.casefold() == repo.casefold()
            and primary.transaction.pull_request == pr,
            "primary result transaction binding does not match snapshot coordinates",
        )


def _load_pre_decision_primary(
    path: Path,
    *,
    repo: str,
    pr: int,
    base_sha: str,
    head_sha: str,
    attest_offline_coordinates: bool = False,
) -> ReviewResult:
    text = _read_bounded_utf8_no_symlink(
        path, maximum=_MAX_PRIMARY_BYTES, label="primary result"
    )
    try:
        raw = strict_json(text)
    except Exception as exc:
        raise CaptureError("primary result must be strict JSON") from exc
    _require(isinstance(raw, dict), "primary result must be a JSON object")
    # Never strip a post-decision record.
    _require(
        "decision_pass" not in raw or raw["decision_pass"] is None,
        "refusing post-decision primary result with non-null decision_pass",
    )
    try:
        primary = ReviewResult.from_dict(raw)
    except Exception as exc:
        raise CaptureError("primary result failed ReviewResult validation") from exc
    if primary.transaction is None:
        _require(
            attest_offline_coordinates,
            "primary result lacks transaction binding; pass --attest-offline-coordinates to attest coordinates",
        )
    _verify_primary_binding(
        primary, repo=repo, pr=pr, base_sha=base_sha, head_sha=head_sha
    )
    return primary


def _run_primary_review(
    configuration: ProductConfiguration,
    *,
    diff_text: str,
    repo: str,
    pr: int,
    base_sha: str,
    head_sha: str,
) -> ReviewResult:
    # Strip the shadow decision block before resolving primary provider settings
    # so neither decision routing nor decision credential lookup is performed.
    primary_config = replace(
        configuration,
        decision=DecisionConfiguration(enabled=False),
    )
    try:
        _, review_settings = v6_provider_settings(primary_config)
        provider = default_registry().create(review_settings)
    except Exception as exc:
        raise CaptureError("unable to initialize configured primary provider") from exc
    request = ReviewRequest(
        diff=diff_text,
        base_sha=base_sha,
        head_sha=head_sha,
        repository=repo,
        pull_request_number=pr,
    )
    budget = ResourceBudget.for_limits(request.limits)
    service = ReviewService(
        provider=provider,
        decision_configuration=DecisionConfiguration(enabled=False),
        decision_provider=None,
    )
    try:
        primary = service.review(
            request,
            trusted_base_sha=base_sha,
            trusted_head_sha=head_sha,
            budget=budget,
        )
    except Exception as exc:
        raise CaptureError("isolated primary review failed") from exc
    _verify_primary_binding(
        primary, repo=repo, pr=pr, base_sha=base_sha, head_sha=head_sha
    )
    return primary


def _load_native_gates(
    path: Path, *, unresolved_carried_blockers: bool | None
) -> dict[str, Any]:
    text = _read_bounded_utf8_no_symlink(
        path, maximum=_MAX_NATIVE_GATES_BYTES, label="native gates"
    )
    try:
        gates = strict_json(text)
    except Exception as exc:
        raise CaptureError("native gates must be strict JSON") from exc
    _require(isinstance(gates, dict), "native gates must be a JSON object")
    carried = gates.get("carried_instances")
    _require(
        isinstance(carried, list)
        and len(carried) <= 4096
        and all(map(sha256, carried))
        and len(carried) == len(set(carried)),
        "native_gates.carried_instances must be a list of unique 64-hex digests",
    )
    _require(
        unresolved_carried_blockers is None
        or bool(carried) == unresolved_carried_blockers,
        "unresolved_carried_blockers disagrees with native_gates.carried_instances",
    )
    return gates


def _self_verify_bundle(
    *,
    snapshot_path: Path,
    diff_path: Path,
    primary_path: Path,
    config_path: Path,
    snapshot_sha256: str,
) -> None:
    ns = argparse.Namespace(
        snapshot=snapshot_path,
        diff=diff_path,
        primary=primary_path,
        config=config_path,
        snapshot_sha256=snapshot_sha256,
    )
    try:
        snap, request, primary, _, complete = replay_clef_shadow.inputs(ns)
        if "native_gates" in snap:
            evidence_binding = {
                "evidence_scope": "none",
                "evidence_scope_sha256": digest(["none", [], None]),
            }
            replay_clef_shadow.frozen_gates(
                snap, request, primary, complete, evidence_binding
            )
    except Exception as exc:
        raise CaptureError(
            "emitted bundle failed replay_clef_shadow validation"
        ) from exc


def capture_snapshot(args: argparse.Namespace) -> dict[str, Any]:
    _require(
        isinstance(args.repo, str) and bool(_REPO_RE.fullmatch(args.repo)),
        "repository must be OWNER/REPO",
    )
    _require(
        type(args.pr) is int and args.pr > 0,
        "pull request number must be a positive integer",
    )
    _require(
        isinstance(args.head_sha, str) and bool(_SHA1_RE.fullmatch(args.head_sha)),
        "head_sha must be a lowercase 40-hex SHA",
    )
    if args.base_sha is not None:
        _require(
            isinstance(args.base_sha, str) and bool(_SHA1_RE.fullmatch(args.base_sha)),
            "base_sha must be a lowercase 40-hex SHA",
        )

    config_bytes = _read_bounded_bytes(
        args.config, maximum=_MAX_CONFIG_BYTES, label="config"
    )
    configuration = _validate_configuration(config_bytes)

    output_dir = _prepare_output_dir(args.output_dir)

    uses_live_github = (
        args.base_sha is None
        or args.diff is None
        or args.intent_comment is None
        or args.receipt_comment is None
    )
    base_sha = (
        _fetch_pr_base_sha(
            args.repo,
            args.pr,
            args.head_sha,
            expected_base_sha=args.base_sha,
        )
        if uses_live_github
        else args.base_sha
    )

    raw_diff = (
        _read_bounded_utf8_no_symlink(args.diff, maximum=_MAX_DIFF_BYTES, label="diff")
        if args.diff is not None
        else _fetch_pr_diff(args.repo, args.pr)
    )
    diff_text = _normalize_lf(raw_diff)
    diff_bytes = diff_text.encode("utf-8")
    _require(len(diff_bytes) <= _MAX_DIFF_BYTES, "normalized diff exceeds size limit")

    if args.intent_comment is not None and args.receipt_comment is not None:
        intent_texts = [
            _read_bounded_utf8_no_symlink(
                args.intent_comment,
                maximum=_MAX_COMMENT_BYTES,
                label="intent comment",
            )
        ]
        receipt_texts = [
            _read_bounded_utf8_no_symlink(
                args.receipt_comment,
                maximum=_MAX_COMMENT_BYTES,
                label="receipt comment",
            )
        ]
    else:
        fetched_bodies: list[str] | None = None
        if args.intent_comment is not None:
            intent_texts = [
                _read_bounded_utf8_no_symlink(
                    args.intent_comment,
                    maximum=_MAX_COMMENT_BYTES,
                    label="intent comment",
                )
            ]
        else:
            fetched_bodies = _fetch_pr_comment_bodies(args.repo, args.pr)
            intent_texts = fetched_bodies
        if args.receipt_comment is not None:
            receipt_texts = [
                _read_bounded_utf8_no_symlink(
                    args.receipt_comment,
                    maximum=_MAX_COMMENT_BYTES,
                    label="receipt comment",
                )
            ]
        else:
            if fetched_bodies is None:
                fetched_bodies = _fetch_pr_comment_bodies(args.repo, args.pr)
            receipt_texts = fetched_bodies

    intent, receipt = _extract_matching_ledger_pair(
        intent_texts=intent_texts,
        receipt_texts=receipt_texts,
        head_sha=args.head_sha,
    )

    if args.primary_result is not None:
        primary = _load_pre_decision_primary(
            args.primary_result,
            repo=args.repo,
            pr=args.pr,
            base_sha=base_sha,
            head_sha=args.head_sha,
            attest_offline_coordinates=bool(args.attest_offline_coordinates),
        )
    else:
        primary = _run_primary_review(
            configuration,
            diff_text=diff_text,
            repo=args.repo,
            pr=args.pr,
            base_sha=base_sha,
            head_sha=args.head_sha,
        )

    unresolved_carried_blockers: bool | None = (
        None
        if args.unresolved_carried_blockers is None
        else args.unresolved_carried_blockers == "true"
    )
    finding_classification: str | None = args.finding_classification

    native_gates: dict[str, Any] | None = None
    if args.native_gates is not None:
        native_gates = _load_native_gates(
            args.native_gates,
            unresolved_carried_blockers=unresolved_carried_blockers,
        )

    primary_bytes = canonical(primary.to_dict()).encode("utf-8")
    _require(
        len(primary_bytes) <= _MAX_PRIMARY_BYTES, "primary JSON exceeds size limit"
    )

    diff_path = output_dir / "diff.patch"
    config_path = output_dir / "config.yml"
    primary_path = output_dir / "primary.json"
    snapshot_path = output_dir / "snapshot.json"
    manifest_path = output_dir / "bundle-manifest.json"

    created_paths: list[Path] = []
    try:
        for path in (
            diff_path,
            config_path,
            primary_path,
            snapshot_path,
            manifest_path,
        ):
            if not path.exists() and not path.is_symlink():
                created_paths.append(path)

        diff_sha256 = _write_private_bytes(diff_path, diff_bytes)
        config_sha256 = _write_private_bytes(config_path, config_bytes)
        primary_sha256 = _write_private_bytes(primary_path, primary_bytes)

        snapshot: dict[str, Any] = {
            "base_sha": base_sha,
            "head_sha": args.head_sha,
            "repository": args.repo,
            "pull_request": args.pr,
            "diff_sha256": diff_sha256,
            "primary_sha256": primary_sha256,
            "config_sha256": config_sha256,
            "publication_intent": format_v6_record_marker(intent),
            "publication_receipt": format_v6_record_marker(receipt),
            "finding_classification": finding_classification,
            "unresolved_carried_blockers": unresolved_carried_blockers,
        }
        if native_gates is not None:
            snapshot["native_gates"] = native_gates

        snapshot_bytes = canonical(snapshot).encode("utf-8")
        snapshot_sha256 = _write_private_bytes(snapshot_path, snapshot_bytes)

        _self_verify_bundle(
            snapshot_path=snapshot_path,
            diff_path=diff_path,
            primary_path=primary_path,
            config_path=config_path,
            snapshot_sha256=snapshot_sha256,
        )

        manifest: dict[str, Any] = {
            "schema_version": "1.0",
            "repository": args.repo,
            "pull_request": args.pr,
            "base_sha": base_sha,
            "head_sha": args.head_sha,
            "snapshot_sha256": snapshot_sha256,
            "diff_sha256": diff_sha256,
            "primary_sha256": primary_sha256,
            "config_sha256": config_sha256,
            "finding_classification": finding_classification,
            "unresolved_carried_blockers": unresolved_carried_blockers,
            "has_native_gates": native_gates is not None,
            "github_writes": 0,
        }
        _write_private_bytes(manifest_path, canonical(manifest).encode("utf-8"))
        return manifest
    except BaseException:
        for path in created_paths:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="GitHub repository OWNER/REPO")
    parser.add_argument("--pr", required=True, type=int, help="Pull request number")
    parser.add_argument("--head-sha", required=True, help="Pinned 40-hex PR head SHA")
    parser.add_argument(
        "--base-sha",
        help=(
            "Operator-pinned 40-hex PR base SHA (must match the PR's actual base "
            "commit; verified against GitHub when live fetches run, or fetched "
            "read-only if omitted)"
        ),
    )
    parser.add_argument(
        "--config",
        required=True,
        type=Path,
        help="Trusted shadow configuration YAML (decision.verdict_mode=shadow)",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="Private output directory outside any repository checkout (mode 0700)",
    )
    parser.add_argument(
        "--diff", type=Path, help="Pre-captured PR diff file (optional)"
    )
    parser.add_argument(
        "--intent-comment",
        type=Path,
        help="Pre-captured comment/marker containing WriteIntentRecord (optional)",
    )
    parser.add_argument(
        "--receipt-comment",
        type=Path,
        help="Pre-captured comment/marker containing CompletionReceiptRecord (optional)",
    )
    primary_group = parser.add_mutually_exclusive_group(required=True)
    primary_group.add_argument(
        "--primary-result",
        type=Path,
        help="Pre-decision ReviewResult JSON (must have decision_pass null/omitted)",
    )
    primary_group.add_argument(
        "--run-primary",
        action="store_true",
        help="Run an isolated primary review with decision.enabled=False on the pinned diff",
    )
    parser.add_argument(
        "--attest-offline-coordinates",
        action="store_true",
        help=(
            "Explicitly attest that an externally supplied --primary-result "
            "without a transaction binding matches the pinned repository, PR, "
            "base SHA, and head SHA"
        ),
    )
    parser.add_argument(
        "--finding-classification",
        choices=("validated-inputs-v1",),
        default=None,
        help="Explicitly attested finding classification (omitted/null if unknown)",
    )
    parser.add_argument(
        "--unresolved-carried-blockers",
        choices=("true", "false"),
        default=None,
        help="Explicitly attested carried-blocker status (omitted/null if unknown)",
    )
    parser.add_argument(
        "--native-gates",
        type=Path,
        help="Optional pre-captured native_gates JSON matching replay_clef_shadow schema",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        manifest = capture_snapshot(args)
    except CaptureError as exc:
        print(f"Shadow snapshot capture rejected: {exc}", file=sys.stderr)
        return 2
    except Exception:
        print(
            "Shadow snapshot capture failed; no GitHub action performed",
            file=sys.stderr,
        )
        return 2
    print(json.dumps(manifest, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
