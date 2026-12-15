"""Normally imported hosted commands with explicit engine CLI dependencies."""

from __future__ import annotations

import argparse
import importlib.metadata
import re
import sys
import tomllib
from pathlib import Path
from typing import TYPE_CHECKING

import review_sensei.cli as engine_cli
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.outcomes import RunOutcome

if TYPE_CHECKING:
    from review_sensei_github.http import GitHubHttp


def _collaborator_permission(
    http: GitHubHttp,
    *,
    token: str,
    repository: str,
    actor: str,
) -> str:
    """Read live collaborator permission for a repository actor."""

    if not re.fullmatch(r"[A-Za-z0-9-]{1,39}", actor):
        raise ReviewInputError("maintainer actor is invalid")
    permission_status, permission_body = http.request(
        "GET",
        http.repository_path(repository, f"/collaborators/{actor}/permission"),
        token=token,
    )
    permission = (
        permission_body.get("permission") if isinstance(permission_body, dict) else None
    )
    if permission_status != 200 or not isinstance(permission, str):
        raise ReviewInputError("collaborator permission is unavailable")
    # GitHub projects the built-in maintain role onto legacy permission=write.
    # Only that exact pair supplies maintain authority; ordinary write and
    # custom roles retain their legacy permission and the existing denial.
    if (
        permission == "write"
        and isinstance(permission_body, dict)
        and permission_body.get("role_name") == "maintain"
    ):
        permission = "maintain"
    return permission


def hosted_package_version() -> str:
    """Return the installed hosted version, or the source project version."""

    try:
        return importlib.metadata.version("review-sensei-github")
    except importlib.metadata.PackageNotFoundError:
        project = Path(__file__).resolve().parents[2] / "pyproject.toml"
        try:
            with project.open("rb") as handle:
                version = tomllib.load(handle)["project"]["version"]
        except (OSError, tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
            raise ReviewInputError(
                "review-sensei-github package metadata is unavailable"
            ) from exc
        if not isinstance(version, str) or not version:
            raise ReviewInputError(
                "review-sensei-github package metadata is unavailable"
            )
        return version


def _resolve_hosted_openrouter_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei resolve-hosted-openrouter",
        description=(
            "Resolve and validate hosted OpenRouter model and upstream "
            "from workflow environment variables."
        ),
    )
    parser.add_argument(
        "action",
        choices=("model", "upstream", "both"),
        help="Emit resolved model, upstream, or both as a tab-separated line.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=hosted_package_version(),
        help="Print the installed review-sensei-github version and exit",
    )
    return parser


def _host_plan_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="review-sensei host-plan",
        description=(
            "Resolve the trusted hosted backend, runner requirement, and GitHub "
            "policy without provider or GitHub calls."
        ),
    )
    parser.add_argument(
        "--config",
        type=Path,
        help=(
            "Configuration file to resolve; defaults to .reviewsensei.yml when "
            "present, then packaged defaults."
        ),
    )
    parser.add_argument("--provider", help="Backend override (inference.backend)")
    parser.add_argument("--model", help="Model override (inference.model)")
    parser.add_argument(
        "--github-output",
        type=Path,
        help=(
            "Write the plan as Actions environment-file lines to this path. "
            "The workflow passes its own $GITHUB_OUTPUT file; the command never "
            "reads that variable itself."
        ),
    )
    parser.add_argument("--json", action="store_true", dest="as_json")
    return parser


def _run_host_plan_command(arguments: list[str]) -> int:
    args = _host_plan_parser().parse_args(arguments)
    try:
        from review_sensei.hosted import (
            hosted_plan_outputs,
            load_and_plan_hosted,
            render_hosted_plan,
            write_github_outputs,
        )

        plan = load_and_plan_hosted(
            args.config,
            cli_provider=args.provider,
            cli_model=args.model,
        )
        if args.github_output is not None:
            write_github_outputs(args.github_output, hosted_plan_outputs(plan))
        sys.stdout.write(render_hosted_plan(plan, as_json=args.as_json))
        return 0
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        engine_cli._print_offline_error(exc)
        return 2


def _report_broker_failure(error: BaseException, args: argparse.Namespace) -> bool:
    """Supplement broker failures without changing exits or wrapper semantics."""
    from review_sensei.broker_diagnostics import exception_broker_diagnostic
    from review_sensei_github.errors import GitHubHTTPTransientError

    diagnostic = exception_broker_diagnostic(error)
    if diagnostic is None:
        return False
    transient = isinstance(error, GitHubHTTPTransientError)
    token = "broker_temporarily_unavailable" if transient else "broker_rejected"
    print(f"review-sensei: {diagnostic.message()}", file=sys.stderr)
    print(f"review-sensei: reason={token}", file=sys.stderr)
    try:
        engine_cli.emit_host_outcome(
            RunOutcome(
                status="action_required",
                diagnostic=token,
                stage_summary=diagnostic.metadata(),
            ),
            output_path=getattr(args, "outcome", None),
        )
    except (OSError, ValueError, ReviewSenseiError):
        # Optional output must never replace the original failure or its exit.
        print("review-sensei: broker diagnostic output unavailable", file=sys.stderr)
    return True


report_broker_failure = _report_broker_failure
run_host_plan = _run_host_plan_command
resolve_hosted_openrouter_parser = _resolve_hosted_openrouter_parser


from review_sensei.source_registry import seal_module as _seal_original_source  # noqa: E402

_seal_original_source()
