"""Closed CLI option set for one local, private evidence-producing review."""

from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from dataclasses import replace
from pathlib import Path

from ..diff import analyze_diff
from ..diff_inventory import build_diff_inventory
from ..models import ReviewRequest
from ..presentation import render_review
from ..providers import OllamaProvider, ReviewProvider, default_registry
from ..review_decision_contract import strict_json
from ..typed_review import (
    STAGE_NAME,
    TypedReview,
    canonical,
    digest,
    require,
    validate_snapshot,
)
from ..validation import DEFAULT_REVIEW_LIMITS, read_bounded_utf8
from .inference_config import (
    DEFAULT_LOCAL_BASE_URL,
    _review_exit_status,
    _validate_live_profile_gates,
    resolve_review_inference,
)

_MAX = DEFAULT_REVIEW_LIMITS.max_diff_bytes
_REQUEST_SCHEMA = "review-sensei.evidence-request/1"


def _write(path: Path, raw: bytes) -> None:
    require(len(raw) <= _MAX)
    # Publish a complete private file without replacing a competing path,
    # including a dangling symlink. Require create-only hard link support.
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            temporary = Path(out.name)
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        path.hardlink_to(temporary)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _validate_options(args: argparse.Namespace, argv: list[str]) -> None:
    # Base and head are mandatory for both the fixture and local routes.
    flags = {
        "--diff",
        "--config",
        "--provider",
        "--model",
        "--head-sha",
        "--base-sha",
        "--output",
        "--outcome",
        "--exit-semantics",
        "--format",
        "--no-learning-proposals",
        "--review-evidence",
        "--evidence-request",
    }
    if args.provider == "fixture":
        flags.add("--fixture-response")
        require(args.model == "fixture-v1")
    else:
        require(args.provider == "local-ollama")
    # This operation does not silently ignore custom stages, recovery,
    # provider flags, hosted hooks, learning, or any other optional behavior.
    require(
        sorted(token.partition("=")[0] for token in argv if token.startswith("--"))
        == sorted(flags)
        and args.format == "json"
        and args.exit_semantics == "review"
        and not args.propose_learnings
    )
    require(
        args.base_sha != args.head_sha
        and all(
            re.fullmatch(r"[0-9a-f]{40}", value)
            for value in (args.base_sha, args.head_sha)
        )
    )
    outputs = (args.output, args.outcome, args.review_evidence)
    require(
        len({p.resolve() for p in outputs}) == 3
        and all(
            p.parent.is_dir() and not p.exists() and not p.is_symlink() for p in outputs
        )
    )


def run_evidence(args: argparse.Namespace, argv: list[str]) -> int:
    _validate_options(args, argv)
    config = read_bounded_utf8(args.config, maximum=64, label="config")
    require(config == "schema: 1\n")
    diff = read_bounded_utf8(args.diff, maximum=_MAX, label="diff")
    inventory = build_diff_inventory(diff)
    analysis = analyze_diff(diff)
    request = strict_json(
        read_bounded_utf8(args.evidence_request, maximum=_MAX, label="admission")
    )
    if not isinstance(request, dict) or request.get("schema") != _REQUEST_SCHEMA:
        raise ValueError("unsupported evidence request schema")
    snapshot = request.get("snapshot")
    if not isinstance(snapshot, dict):
        raise ValueError("missing snapshot")
    invocation = request.get("invocation_id")
    require(isinstance(invocation, str) and re.fullmatch(r"[0-9a-f]{64}", invocation))
    snapshot_sha256 = validate_snapshot(analysis, snapshot)
    require(request.get("snapshot_sha256") == snapshot_sha256)
    fixture_sha256 = request.get("fixture_sha256")
    if args.provider == "fixture":
        require(
            isinstance(fixture_sha256, str)
            and re.fullmatch(r"[0-9a-f]{64}", fixture_sha256)
        )
    else:
        require(fixture_sha256 is None)
    admission = {
        "schema": _REQUEST_SCHEMA,
        "invocation_id": invocation,
        "base_sha": args.base_sha,
        "head_sha": args.head_sha,
        "diff_sha256": inventory["diff_sha256"],
        "snapshot_sha256": snapshot_sha256,
        "config_sha256": digest(config.encode()),
        "provider": args.provider,
        "model": args.model,
        "fixture_sha256": fixture_sha256,
    }
    # Check the complete input without mutating it. The private snapshot
    # travels only in the request; its verified digest stays in admission.
    require(request == {**admission, "snapshot": snapshot})
    # Reuse ordinary provider and model validation. No remote profiles, keys,
    # custom endpoints or secondary routes are admitted by this operation.
    _validate_live_profile_gates(args, argv)
    settings, key = resolve_review_inference(args, argv, include_shared_routing=False)
    require(
        settings.model == admission["model"]
        and key is None
        and settings.api_key is None
        and settings.profile is None
        and not settings.allow_custom_endpoint
        and (
            (
                admission["provider"] == "fixture"
                and settings.name == "fixture"
                and not settings.base_url
            )
            or (
                admission["provider"] == "local-ollama"
                and settings.name == "ollama"
                and settings.base_url == DEFAULT_LOCAL_BASE_URL
            )
        )
    )
    provider: ReviewProvider
    if settings.name == "ollama":
        # Even well-formed JSON cannot attest a truncated generation.
        provider = OllamaProvider(
            base_url=DEFAULT_LOCAL_BASE_URL,
            model=args.model,
            timeout_seconds=settings.timeout_seconds or 900,
            max_output_tokens=4096,
            allow_model_override=False,
            require_completion_metadata=True,
        )
    else:
        provider = default_registry().create(settings)
    service = TypedReview(provider, snapshot_sha256, fixture_sha256)
    run = service.run(
        ReviewRequest(
            diff=diff,
            metadata={"typed_diff_sha256": digest(diff.encode())},
            model=settings.model,
            base_sha=args.base_sha,
            head_sha=args.head_sha,
            active_category_ids=("correctness",),
            propose_learnings=False,
        )
    )
    # Same identity binding and rendering as the ordinary native CLI. Do not
    # emit the private typed output to Actions summaries or standard output.
    require(
        run.outcome.base_sha in (None, args.base_sha)
        and run.outcome.head_sha in (None, args.head_sha)
    )
    outcome = replace(run.outcome, base_sha=args.base_sha, head_sha=args.head_sha)
    outcome_bytes = (json.dumps(outcome.to_dict(), indent=2) + "\n").encode()
    if outcome.status != "reviewed":
        # Retain failed-attempt accounting without a success-like record.
        _write(args.outcome, outcome_bytes)
        raise ValueError("typed stage did not complete")
    result = service.completed_result(run, inventory)
    require(result.provider == settings.name and result.model == settings.model)
    result_bytes = render_review(result, output_format="json").encode()
    verification, complete = service.verify(result, analysis, snapshot, args.head_sha)
    code = _review_exit_status(
        args,
        outcome,
        required_fixes=complete and any(c.blocks_approval for c in result.comments),
        required_decisions=not complete or any(c.needs_human for c in result.comments),
    )
    record = {
        "schema": "review-sensei.evidence/1",
        "admission": admission,
        "inventory": inventory,
        "coverage": result.to_dict()["coverage"],
        "stage": STAGE_NAME,
        "stage_output": service.accepted,
        "stage_output_sha256": digest(canonical(service.accepted)),
        "response_sha256": service.response_sha256,
        "verification": verification,
        "result_sha256": digest(result_bytes),
        "outcome_sha256": digest(outcome_bytes),
        "exit_code": code,
    }
    # Stage every document in memory first. No reviewed outcome can appear
    # before the verified result and sidecar. The runner must still observe
    # the actual exit: publication across multiple paths is not atomic.
    evidence_bytes = canonical(record)
    require(max(len(result_bytes), len(evidence_bytes), len(outcome_bytes)) <= _MAX)
    _write(args.output, result_bytes)
    _write(args.review_evidence, evidence_bytes)
    _write(args.outcome, outcome_bytes)
    return code
