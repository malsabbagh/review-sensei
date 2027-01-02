"""ReviewSensei CLI subpackage module."""

# mypy: disable-error-code=override

from __future__ import annotations

import argparse
import os
from pathlib import Path

from ..configuration import (
    documented_backend_names,
    internal_backend_names,
)
from ..learnings import (
    DEFAULT_LEARNING_DIRECTORY,
)
from ..outcomes import (
    DEFAULT_RECOVERY_TTL_SECONDS,
)
from ..presentation import RENDER_FORMATS
from .inference_config import (
    _add_allow_custom_endpoint_argument,
    _positive_float,
)
from .replay_and_session import (
    _package_version,
    _ProviderArgumentParser,
)


def _add_reasoning_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--reasoning",
        choices=("off", "low", "medium", "high"),
        help="Portable reasoning preference for a supported provider/model",
    )
    parser.add_argument(
        "--max-output-tokens",
        help="Per-call token allowance or provider_default to omit the wire field",
    )
    parser.add_argument(
        "--context-output-reserve-tokens",
        help="Output headroom used only for qualified context planning",
    )
    parser.add_argument(
        "--max-calls", help="Per-stage call ceiling within the whole-review budget"
    )
    parser.add_argument(
        "--max-retries", help="Per-stage retry ceiling within the whole-review budget"
    )
    parser.add_argument(
        "--provider-options",
        help="Provider-scoped JSON of adapter-declared options; not credential settings",
    )


def _parser(*, include_hosted: bool = False) -> argparse.ArgumentParser:
    parser = _ProviderArgumentParser(
        prog="review-sensei",
        description="Run a provider-neutral AI review against a unified diff.",
        epilog=(
            "Additional commands use the same first-token dispatch as "
            "prepare-diff, evaluate, github, and promotion: config, doctor, "
            "plan, learnings, evaluate-convergence, assess-delivery, workspace, "
            "prepare-diff, evaluate, github, promotion, autofix, architecture-audit, "
            "knowledge-snapshot."
        ),
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the installed ReviewSensei version and exit",
    )
    parser.add_argument("--diff", type=Path, help="Path to a unified diff file")
    parser.add_argument(
        "--review-evidence",
        type=Path,
        help="Write private one-stage typed evidence to a new file (requires --evidence-request)",
    )
    parser.add_argument(
        "--evidence-request",
        type=Path,
        help="Trusted frozen admission and snapshot for --review-evidence only",
    )
    _add_work_recovery_arguments(parser)
    parser.add_argument(
        "--config",
        type=Path,
        help=(
            "Canonical .reviewsensei.yml configuration file "
            "(default: ./.reviewsensei.yml)"
        ),
    )
    parser.add_argument(
        "--profile",
        default=None,
        help=(
            "Named provider profile (local-private, fast-triage, deep-verification, "
            "openrouter-sonnet, openrouter-gpt)"
        ),
    )
    parser.add_argument(
        "--provider",
        default=None,
        help=(
            "Canonical inference backend: "
            f"{', '.join(documented_backend_names())}, or "
            f"{', '.join(internal_backend_names())} for a repository test "
            "seam. When omitted, an explicit environment or repository route is required."
        ),
    )
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--model", default=None)
    _add_reasoning_arguments(parser)
    parser.add_argument("--api-key-env", default=None)
    parser.add_argument(
        "--fixture-response",
        type=Path,
        help=(
            "Path to a response file for --provider fixture; rejected for "
            "other providers"
        ),
    )
    parser.add_argument(
        "--timeout-seconds",
        type=_positive_float,
        default=None,
    )
    _add_allow_custom_endpoint_argument(parser)
    parser.add_argument(
        "--allow-unqualified-profile",
        action="store_true",
        help=(
            "Authorize live review with an unqualified provider profile before "
            "qualification evidence exists"
        ),
    )
    parser.add_argument("--repository")
    parser.add_argument("--pull-request", type=int)
    parser.add_argument("--title")
    parser.add_argument("--instructions")
    parser.add_argument(
        "--base-sha",
        help=(
            "Exact reviewed base commit SHA; also the trusted snapshot for "
            "symbol-aware context"
        ),
    )
    parser.add_argument(
        "--head-sha",
        help=(
            "Exact reviewed head commit SHA; recorded only as coverage metadata "
            "and never used as the context snapshot or trusted configuration"
        ),
    )
    parser.add_argument(
        "--learning-root",
        type=Path,
        help=(
            "Checked-out target-branch repository containing approved learnings "
            "under .github/review-sensei/learnings"
        ),
    )
    parser.add_argument(
        "--learning-directory",
        type=Path,
        default=DEFAULT_LEARNING_DIRECTORY,
        help="Repository-relative directory containing learning JSON files",
    )
    parser.add_argument(
        "--context-root",
        type=Path,
        default=os.getenv("REVIEWSENSEI_CONTEXT_ROOT"),
        help=(
            "Trusted target-branch checkout used for explicitly configured lens "
            "documents; defaults to --learning-root when omitted"
        ),
    )
    parser.add_argument(
        "--enable-symbol-context",
        action="store_true",
        help=(
            "Opt in to bounded Python symbol-aware source context from the "
            "trusted base snapshot. Default remains documents and learnings only."
        ),
    )
    parser.add_argument(
        "--symbol-context-allowed-path",
        action="append",
        default=[],
        help="Allowed repository-relative path pattern for symbol-aware context",
    )
    parser.add_argument(
        "--context-selection-output",
        type=Path,
        help="Write document selection inventory/provenance JSON (no document contents)",
    )
    parser.add_argument(
        "--symbol-context-max-files",
        type=int,
        default=16,
        help="Maximum files selected by symbol-aware context (default: 16)",
    )
    parser.add_argument(
        "--symbol-context-max-bytes",
        type=int,
        default=128 * 1024,
        help="Maximum total bytes selected by symbol-aware context (default: 131072)",
    )
    parser.add_argument(
        "--symbol-context-max-depth",
        type=int,
        default=1,
        help="Maximum relationship depth for symbol-aware context (default: 1)",
    )
    parser.add_argument(
        "--orchestrate-large-changes",
        action="store_true",
        help=(
            "Opt in to bounded chunk orchestration for changes that exceed a "
            "single per-request diff while remaining within the total-work budget"
        ),
    )
    parser.add_argument(
        "--no-learning-proposals",
        action="store_false",
        dest="propose_learnings",
        help="Do not ask the provider to propose durable repository learnings",
    )
    parser.add_argument(
        "--categories-dir",
        type=Path,
        default=os.getenv("REVIEWSENSEI_CATEGORIES_DIR"),
        help="Trusted directory containing reusable review category JSON files",
    )
    parser.add_argument(
        "--stages-dir",
        type=Path,
        default=os.getenv("REVIEWSENSEI_STAGES_DIR"),
        help="Trusted directory containing ordered stage configuration JSON files",
    )
    parser.add_argument(
        "--stage-overlays-dir",
        type=Path,
        default=os.getenv("REVIEWSENSEI_STAGE_OVERLAYS_DIR"),
        help="Trusted directory containing minimal additive stage overlay JSON files",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write the rendered review to a file instead of stdout",
    )
    parser.add_argument(
        "--format",
        choices=RENDER_FORMATS,
        default="text",
        help=(
            "Review output format: text (default, readable terminal text), "
            "markdown, or json (the versioned review-result document). "
            "Only the selected format is written to --output or stdout; "
            "progress and errors stay on stderr"
        ),
    )
    parser.add_argument(
        "--exit-semantics",
        choices=("review", "operational"),
        default="review",
        help=(
            "Exit contract: 'review' (default) returns 0 with no required "
            "fixes, 1 when required fixes remain, and 2 when the review could "
            "not complete; 'operational' keeps the host/launcher contract of "
            "0 for non-failure outcomes (including partial and skipped runs) "
            "and 1 for failures or required human action; neither code "
            "establishes full review coverage or approval"
        ),
    )
    parser.add_argument(
        "--transaction",
        action="store_true",
        help=(
            "Opt into the identity-bound analysis/publication transaction; "
            "use --configuration-context-output when the later publisher "
            "needs a serialized trusted configuration context"
        ),
    )
    parser.add_argument(
        "--configuration-context-output",
        type=Path,
        help=(
            "Write the trusted, secret-free configuration context needed to "
            "publish an identity-bound result; this also opts into the "
            "transaction and requires an operator review mode plus an explicit "
            "session ledger. Protect the emitted file: it becomes trusted "
            "admission input for the later github review command"
        ),
    )
    parser.add_argument(
        "--admission-context-output",
        type=Path,
        help=(
            "Write the trusted, secret-free admission context (prior baseline "
            "and current review context cache key) needed to publish a later "
            "verification round; this also opts into the transaction. Protect "
            "the emitted file: it becomes trusted admission input for the "
            "later github review command"
        ),
    )
    parser.add_argument(
        "--outcome",
        type=Path,
        help="Write the structured run-outcome JSON for this invocation",
    )
    parser.add_argument(
        "--checkpoint-evidence-output",
        type=Path,
        help=(
            "Retain the full validated result before durable checkpointing; "
            "diagnostic evidence only, never publication authorization. "
            "This opt-in file contains review content"
        ),
    )
    parser.add_argument(
        "--checkpoint-diagnostics-output",
        type=Path,
        help="Write sanitized count/byte diagnostics when baseline persistence overflows",
    )
    parser.add_argument(
        "--recovery-artifact",
        type=Path,
        help="Write an opt-in, identity-bound publication recovery artifact",
    )
    parser.add_argument(
        "--recovery-ttl-seconds",
        type=int,
        default=DEFAULT_RECOVERY_TTL_SECONDS,
        help="Expiry window for --recovery-artifact (max 86400 seconds)",
    )
    parser.add_argument(
        "--review-mode",
        help=(
            "Review-convergence mode: merge-focused (default), advisory, or "
            "strict. Legacy settings must be migrated before execution. "
            "Operator modes enforce C5 round "
            "admission before inference when a session ledger is present."
        ),
    )
    parser.add_argument(
        "--local-session",
        action="store_true",
        help=(
            "Run one explicit persistent-local session: opt into the "
            "identity-bound transaction and store its ledger in the "
            "platform-appropriate per-user state directory. No internal "
            "artifact paths are required; override the location with "
            "--session-ledger"
        ),
    )
    parser.add_argument(
        "--session-ledger",
        type=Path,
        help=(
            "Local directory for the issue #136 durable session ledger; "
            "defaults to the platform per-user state directory when "
            "--local-session is set, otherwise a session ledger must be "
            "supplied explicitly. Operator modes reserve before inference "
            "and refuse unadmitted rounds."
        ),
    )
    parser.add_argument(
        "--sensei-dir",
        action="append",
        default=None,
        help=(
            "Opt-in private Sensei durable workspace root (overrides SENSEI_DIR "
            "and workspace.root; conflicting repeated values fail closed)"
        ),
    )
    parser.add_argument(
        "--workspace-id",
        default=None,
        help="Optional expected workspace_id when binding to --sensei-dir",
    )
    if include_hosted:
        reanalysis = parser.add_mutually_exclusive_group()
        reanalysis.add_argument(
            "--rescan",
            action="store_true",
            help="Authorize one fresh attempt for a published incomplete head from a verified human Actions event.",
        )
        reanalysis.add_argument(
            "--review-remaining",
            action="store_true",
            help="Continue exact authenticated partial coverage for one new human event; refuses missing/stale scope instead of starting a full rescan.",
        )
        parser.add_argument(
            "--github-session-ledger",
            action="store_true",
            help=(
                "Checkpoint the identity-bound transaction into the "
                "broker-attested GitHub issue-comment session ledger; the hosted "
                "publication boundary reads that same comment, so a fresh runner "
                "continues the durable rounds and baselines. Requires --transaction."
            ),
        )
        parser.add_argument(
            "--repository-id",
            type=int,
            help="GitHub repository database ID required for the hosted session ledger",
        )
        parser.add_argument(
            "--app-slug",
            default="reviewsensei[bot]",
            help=(
                "App login whose issue comments are trusted as the hosted session marker"
            ),
        )
        parser.add_argument(
            "--oidc-token",
            help="Optional GitHub Actions OIDC assertion for the hosted ledger.",
        )
    parser.add_argument(
        "--core-profile",
        type=Path,
        default=None,
        metavar="PATH",
        help="Explicit local sensei.activation/1 operator profile JSON path",
    )
    parser.add_argument(
        "--core-mode",
        choices=("standalone", "preview", "enabled"),
        default=None,
        help="Per-invocation Core activation mode (standalone, preview, enabled)",
    )
    parser.add_argument(
        "--core-explain",
        action="store_true",
        help=(
            "Emit redacted Core activation readiness and refusal diagnostics "
            "with zero side effects or credential reads"
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Format Core activation diagnostics or preview output as JSON",
    )
    return parser


def _prepare_diff_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei prepare-diff",
        description="Validate refs and prepare a bounded unified diff.",
    )
    parser.add_argument("--base-ref")
    parser.add_argument("--head-ref")
    parser.add_argument("--head-repository")
    parser.add_argument("--repository", type=Path, default=Path("."))
    parser.add_argument("--output", type=Path, default=Path("pr.patch"))
    parser.add_argument("--max-diff-bytes", type=int)
    parser.add_argument("--max-diff-lines", type=int)
    parser.add_argument("--max-diff-files", type=int)
    parser.add_argument("--max-diff-hunks", type=int)
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the installed ReviewSensei version and exit",
    )
    return parser


def _assess_delivery_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei assess-delivery",
        description=(
            "Run deterministic, read-only delivery-integrity assessment against "
            "an exact Git diff-tree inventory and explicit receipt bindings."
        ),
    )
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--claims", type=Path, default=None)
    parser.add_argument(
        "--ci-receipt",
        dest="ci_receipts",
        type=Path,
        action="append",
        default=[],
    )
    parser.add_argument("--qa-export", type=Path, default=None)
    parser.add_argument("--qa-export-sha256", default=None)
    parser.add_argument("--qa-report", type=Path, default=None)
    parser.add_argument("--build-receipt", type=Path, default=None)
    parser.add_argument("--review-receipt", type=Path, default=None)
    parser.add_argument(
        "--pstack-receipt",
        dest="pstack_receipts",
        type=Path,
        action="append",
        default=[],
    )
    parser.add_argument("--include-working-tree", action="store_true")
    parser.add_argument("--prior-receipt", type=Path, default=None)
    parser.add_argument("--receipt-output", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument(
        "--format",
        choices=("json", "markdown", "text"),
        default="json",
    )
    return parser


def _evaluate_parser() -> argparse.ArgumentParser:
    parser = _ProviderArgumentParser(
        prog="review-sensei evaluate",
        description="Run a provider-neutral evaluation against a versioned corpus.",
    )
    parser.add_argument(
        "--corpus", type=Path, default=Path("evaluation/v1/corpus.json")
    )
    parser.add_argument(
        "--mode",
        choices=("fixture", "live"),
        default="fixture",
    )
    parser.add_argument(
        "--profile",
        default=None,
        help=(
            "Named provider profile (local-private, fast-triage, deep-verification, "
            "openrouter-sonnet, openrouter-gpt)"
        ),
    )
    parser.add_argument("--config", type=Path)
    parser.add_argument("--provider")
    parser.add_argument("--base-url")
    parser.add_argument("--model")
    _add_reasoning_arguments(parser)
    parser.add_argument("--api-key-env")
    parser.add_argument("--timeout-seconds", type=_positive_float)
    _add_allow_custom_endpoint_argument(parser)
    parser.add_argument(
        "--allow-unqualified-profile",
        action="store_true",
        help=(
            "Authorize live provider use with an unqualified profile before "
            "qualification evidence exists"
        ),
    )
    parser.add_argument("--provider-version")
    parser.add_argument(
        "--allow-live-model",
        action="store_true",
        help="Acknowledge that a live provider may be called.",
    )
    parser.add_argument(
        "--allow-data-egress",
        action="store_true",
        help="Acknowledge that synthetic corpus data may leave the machine.",
    )
    parser.add_argument(
        "--learning-root",
        type=Path,
        help="Trusted target-branch checkout used for --compare-learnings",
    )
    parser.add_argument(
        "--learning-directory",
        type=Path,
        default=DEFAULT_LEARNING_DIRECTORY,
        help="Repository-relative learnings directory for --compare-learnings",
    )
    parser.add_argument(
        "--learning-id",
        action="append",
        default=[],
        help="Limit --compare-learnings to selected approved learning ids",
    )
    parser.add_argument(
        "--compare-learnings",
        action="store_true",
        help=(
            "Compare fixture cases with and without selected approved learnings. "
            "Reports estimates, not causal proof."
        ),
    )
    parser.add_argument("--output", type=Path)
    return parser


def _doctor_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei doctor",
        description="Run bounded, read-only installation diagnostics.",
    )
    parser.add_argument(
        "--config", type=Path, help="Canonical .reviewsensei.yml configuration file"
    )
    parser.add_argument("--stages-dir", type=Path)
    parser.add_argument("--stage-overlays-dir", type=Path)
    parser.add_argument("--categories-dir", type=Path)
    parser.add_argument("--context-root", type=Path)
    parser.add_argument(
        "--network",
        action="store_true",
        help="Run optional read-only probes (never generate, never mint tokens).",
    )
    parser.add_argument("--repository")
    parser.add_argument("--profile")
    parser.add_argument("--provider")
    parser.add_argument("--base-url")
    _add_allow_custom_endpoint_argument(parser)
    parser.add_argument("--model")
    parser.add_argument("--api-key-env")
    parser.add_argument("--compatibility-manifest", type=Path)
    parser.add_argument(
        "--review-mode",
        help=(
            "Review-convergence mode: merge-focused (default), advisory, or "
            "strict. Legacy settings must be migrated before execution. "
            "Operator modes apply trusted blocker admission at publication."
        ),
    )
    parser.add_argument(
        "--session",
        "--ci",
        action="store_true",
        dest="include_session",
        help=(
            "Check session-backed PR automation admission "
            "(also enabled automatically when --session-ledger or "
            "REVIEWSENSEI_SESSION_LEDGER is set)."
        ),
    )
    parser.add_argument(
        "--session-ledger",
        type=Path,
        help=(
            "Local directory for the issue #136 C3 durable session ledger. "
            "Also reads REVIEWSENSEI_SESSION_LEDGER. Requires --repository "
            "and --pull-request. Display only; doctor never writes."
        ),
    )
    parser.add_argument("--pull-request", type=int)
    parser.add_argument(
        "--allow-data-egress",
        action="store_true",
        help="Authorize read-only probes of a non-loopback provider endpoint.",
    )
    parser.add_argument("--json", action="store_true", dest="as_json")
    return parser


def _plan_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei plan",
        description="Preview a review execution plan without provider or GitHub calls.",
    )
    parser.add_argument(
        "--config", type=Path, help="Canonical .reviewsensei.yml configuration file"
    )
    parser.add_argument("--diff", type=Path)
    parser.add_argument(
        "--diff-inventory-only",
        action="store_true",
        help="Emit only the exact original text diff inventory. Requires --diff and --json.",
    )
    parser.add_argument(
        "--repository",
        help="PR repository identity used when displaying --session-ledger",
    )
    parser.add_argument(
        "--pull-request",
        type=int,
        help="PR number used when displaying --session-ledger",
    )
    parser.add_argument("--title")
    parser.add_argument("--stage", action="append", default=[])
    parser.add_argument("--profile")
    parser.add_argument("--provider")
    parser.add_argument("--base-url")
    _add_allow_custom_endpoint_argument(parser)
    parser.add_argument("--model")
    parser.add_argument("--api-key-env")
    parser.add_argument("--provider-mode")
    parser.add_argument(
        "--review-mode",
        help=(
            "Review-convergence mode: merge-focused (default), advisory, or "
            "strict. Legacy settings must be migrated before execution. "
            "Operator modes apply trusted blocker admission at publication."
        ),
    )
    parser.add_argument("--base-sha")
    parser.add_argument("--head-sha")
    parser.add_argument("--categories-dir", type=Path)
    parser.add_argument(
        "--session-ledger",
        type=Path,
        help=(
            "Local directory for the issue #136 C3 durable session ledger. "
            "Also reads REVIEWSENSEI_SESSION_LEDGER. Display only; plan never writes."
        ),
    )
    parser.add_argument("--json", action="store_true", dest="as_json")
    return parser


def _learnings_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei learnings",
        description=(
            "Inspect approved learning lifecycle diagnostics or opt-in finding "
            "feedback without mutating trusted knowledge."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    diagnose = subparsers.add_parser(
        "diagnose",
        help="Report stale, conflicting, or untraceable approved learnings",
    )
    # ADR 0005 forbids implicitly scanning the current working directory, so
    # the trusted target/base checkout must be supplied explicitly.
    diagnose.add_argument(
        "--learning-root",
        type=Path,
        required=True,
        help="Explicit trusted target/base checkout root to inspect",
    )
    diagnose.add_argument(
        "--learning-directory",
        type=Path,
        default=DEFAULT_LEARNING_DIRECTORY,
    )
    diagnose.add_argument("--json", action="store_true", dest="as_json")
    feedback = subparsers.add_parser(
        "feedback",
        help="Summarize opt-in finding feedback without treating silence as approval",
    )
    feedback.add_argument("--file", type=Path, required=True)
    feedback.add_argument("--learning-root", type=Path)
    feedback.add_argument(
        "--learning-directory",
        type=Path,
        default=DEFAULT_LEARNING_DIRECTORY,
    )
    feedback.add_argument("--json", action="store_true", dest="as_json")
    return parser


def _promotion_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei promotion",
        description=(
            "Emit or validate a promotion-record from evaluation report files. "
            "This command never calls a live provider."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    emit = subparsers.add_parser(
        "emit",
        help="Build a promotion-record from independent evaluation reports",
    )
    emit.add_argument("--report", type=Path, action="append", required=True)
    emit.add_argument("--observed-revision", required=True)
    emit.add_argument("--evaluated-at", required=True)
    reproducibility = emit.add_mutually_exclusive_group(required=True)
    reproducibility.add_argument("--reproducibility-json")
    reproducibility.add_argument("--reproducibility-file", type=Path)
    emit.add_argument(
        "--rollback-decision",
        choices=("revert-to-baseline", "hold", "none"),
        default="revert-to-baseline",
    )
    emit.add_argument(
        "--status",
        choices=("supported", "insufficient", "unsupported"),
    )
    emit.add_argument("--output", type=Path)

    validate = subparsers.add_parser(
        "validate",
        help="Validate a promotion-record against evaluation reports",
    )
    validate.add_argument("--record", type=Path, required=True)
    validate.add_argument("--report", type=Path, action="append", required=True)
    validate.add_argument(
        "--require-supported",
        action="store_true",
        help="Fail unless the record is a validated supported promotion.",
    )
    return parser


def _add_work_recovery_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--work-recovery-dir",
        type=Path,
        help="Private run directory for opt-in authenticated work receipts.",
    )
    parser.add_argument(
        "--work-recovery-key-file",
        type=Path,
        help="Host-owned private authentication key file; requires diagnostics artifact policy.",
    )


def _evaluate_convergence_parser() -> argparse.ArgumentParser:
    from ..sequence import UNAVAILABLE_EVIDENCE_IDENTITY

    parser = argparse.ArgumentParser(
        prog="review-sensei evaluate-convergence",
        description=(
            "Replay a frozen synthetic review sequence against a convergence "
            "policy. Observation-only; does not publish or change the runtime default. "
            "With --observed, exit 0 only when cutover_status is passed. A completed "
            "not_ready report is still written and the process exits 1. Invalid "
            "input, including a legacy review mode, exits 1 without a report."
        ),
    )
    parser.add_argument(
        "--review-mode",
        default="merge-focused",
        help="Policy to replay (default merge-focused). Publication default is merge-focused.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Write JSON instead of a short summary",
    )
    parser.add_argument(
        "--compare-default",
        action="store_true",
        help="Also replay the compatible legacy default for observation-only comparison",
    )
    parser.add_argument(
        "--observed",
        action="store_true",
        help=(
            "Run the real-component offline evidence harness with mocked model "
            "and GitHub edges. Exit 0 only when the cutover gate passes."
        ),
    )
    parser.add_argument(
        "--source-identity",
        default=os.getenv("GITHUB_SHA", UNAVAILABLE_EVIDENCE_IDENTITY),
        help=(
            "Exact source revision for --observed evidence "
            "(default: GITHUB_SHA, or the sentinel unavailable). "
            "Recorded as asserted; not authenticated as a Git SHA."
        ),
    )
    parser.add_argument(
        "--package-identity",
        default=_package_version(),
        help="Exact package identity for --observed evidence",
    )
    parser.add_argument(
        "--workflow-identity",
        default=os.getenv("GITHUB_WORKFLOW_REF", UNAVAILABLE_EVIDENCE_IDENTITY),
        help=(
            "Exact workflow identity for --observed evidence "
            "(default: GITHUB_WORKFLOW_REF, or the sentinel unavailable). "
            "Recorded as asserted; not authenticated as a workflow ref."
        ),
    )
    return parser


def _config_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei config",
        description=(
            "Validate and explain the canonical .reviewsensei.yml configuration. "
            "These commands make no inference calls and request no write capability."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, summary in (
        (
            "validate",
            "Validate the configuration and the effective provider/model combination",
        ),
        ("show", "Print the effective configuration"),
    ):
        subparser = subparsers.add_parser(name, help=summary)
        subparser.add_argument(
            "--config",
            type=Path,
            help="Alternative configuration file (default: .reviewsensei.yml)",
        )
        subparser.add_argument(
            "--provider", default=None, help="Preview an invocation backend override"
        )
        subparser.add_argument(
            "--model", default=None, help="Preview an invocation model override"
        )
        _add_reasoning_arguments(subparser)
        subparser.add_argument("--timeout-seconds", type=_positive_float)
        subparser.add_argument("--profile", help="Preview a named review profile")
        subparser.add_argument("--stages-dir", type=Path)
        subparser.add_argument("--stage-overlays-dir", type=Path)
        subparser.add_argument("--categories-dir", type=Path)
        if name == "show":
            subparser.add_argument(
                "--explain",
                action="store_true",
                help="Include provenance and the omitted fields' default sources",
            )
    return parser
