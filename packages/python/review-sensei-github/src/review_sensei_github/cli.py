"""Command line for the hosted GitHub runtime."""

from __future__ import annotations

import sys

from review_sensei.cli import (
    _doctor_parser,
    _print_offline_error,
    _sigterm_as_keyboard_interrupt,
)
from review_sensei.diagnostics import (
    DOCTOR_ACTION_REQUIRED,
    DOCTOR_UNKNOWN,
    render_diagnostic,
    run_doctor,
)
from review_sensei.errors import ReviewSenseiError
from review_sensei_github.commands import (
    resolve_hosted_openrouter_parser,
    run_host_plan,
)
from review_sensei_github.doctor import with_github_checks
from review_sensei_github.openrouter_workflow import emit_hosted_openrouter_resolution

_PUBLIC = (
    "autofix",
    "v6-run",
    "v6-pilot-run",
    "host-plan",
    "autofix-status",
    "check-hosted-routes",
    "resolve-hosted-openrouter",
    "doctor",
    "setup",
    "workspace",
)
_HELP = {
    "autofix": "inspect an enrolled PR finding or create a private repair preview",
    "v6-run": "one v6 per-PR coordinator review lifecycle",
    "v6-pilot-run": "one opt-in v6 per-PR coordinator recovery lifecycle",
    "host-plan": "resolve the hosted runner plan",
    "autofix-status": "observe an authenticated publication and independent PR gates",
    "check-hosted-routes": "inspect proposed hosted role bindings offline",
    "resolve-hosted-openrouter": "resolve the hosted OpenRouter model",
    "doctor": "run hosted diagnostics",
    "setup": "inspect, diff, or migrate the installed caller workflow",
    "workspace": "inspect or verify hosted v6 durable workspace projections",
}


def _usage() -> str:
    width = max(len(name) for name in _PUBLIC)
    lines = ["usage: review-sensei-github <command> ..."]
    lines.extend(f"  {name.ljust(width)}  {_HELP[name]}" for name in _PUBLIC)
    return "\n".join(lines)


def _normalize(argv: list[str]) -> list[str]:
    """Current command spelling only; historical aliases confer no authority."""
    return list(argv)


def _doctor(arguments: list[str]) -> int:
    parsed = _doctor_parser().parse_args(arguments)
    try:
        report = with_github_checks(
            run_doctor(
                config=parsed.config,
                stages_dir=parsed.stages_dir,
                categories_dir=parsed.categories_dir,
                context_root=parsed.context_root,
                include_network=parsed.network,
                review_mode=parsed.review_mode,
                repository=parsed.repository,
                profile=parsed.profile,
                provider=parsed.provider,
                base_url=parsed.base_url,
                allow_custom_endpoint=parsed.allow_custom_endpoint,
                model=parsed.model,
                api_key_env=parsed.api_key_env,
                compatibility_manifest=parsed.compatibility_manifest,
                allow_data_egress=parsed.allow_data_egress,
                session_ledger=parsed.session_ledger,
                pull_request=parsed.pull_request,
                include_session=parsed.include_session,
            ),
            context_root=parsed.context_root,
        )
        sys.stdout.write(render_diagnostic(report, as_json=parsed.as_json))
        if report["status"] == "action":
            return DOCTOR_ACTION_REQUIRED
        if report["status"] == "unknown":
            return DOCTOR_UNKNOWN
        return 0
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 2


def _resolve_openrouter(arguments: list[str]) -> int:
    parsed = resolve_hosted_openrouter_parser().parse_args(arguments)
    return emit_hosted_openrouter_resolution(parsed.action)


def _setup(arguments: list[str]) -> int:
    import argparse
    import json
    from pathlib import Path

    from review_sensei_github.setup import (
        DEFAULT_PUBLIC_WORKFLOW_TAG,
        WORKFLOW_PATH,
        inspect_installed_caller_drift,
        migrate_caller_preserving_customizations,
    )

    parser = argparse.ArgumentParser(
        prog="review-sensei-github setup",
        description=(
            "Inspect, diff, or migrate the installed ReviewSensei caller workflow "
            "while preserving job customizations."
        ),
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify whether the installed caller workflow matches the current contract.",
    )
    parser.add_argument(
        "--diff",
        action="store_true",
        help="Print a unified diff migrating the installed caller workflow.",
    )
    parser.add_argument(
        "--migrate",
        action="store_true",
        help="Migrate the installed caller workflow while preserving customizations.",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Write the migrated caller workflow in place when used with --migrate.",
    )
    parser.add_argument(
        "--context-root",
        type=Path,
        default=Path("."),
        help="Repository root containing .github/workflows/review-sensei-review.yml.",
    )
    parser.add_argument(
        "--workflow-file",
        type=Path,
        default=None,
        help="Explicit path to a caller workflow file to inspect or migrate.",
    )
    parser.add_argument(
        "--public-workflow-tag",
        default=DEFAULT_PUBLIC_WORKFLOW_TAG,
        help="Use v6-stable for the production V6 caller, or v6 for source-built V6 (default for older callers: v5).",
    )
    parser.add_argument("--json", action="store_true", dest="as_json")
    parsed = parser.parse_args(arguments)
    if parsed.write and not parsed.migrate:
        parser.error("--write requires --migrate")
    try:
        workflow_path = (
            parsed.workflow_file
            if parsed.workflow_file is not None
            else (parsed.context_root / WORKFLOW_PATH)
        )
        content = (
            workflow_path.read_bytes().decode("utf-8")
            if parsed.public_workflow_tag in ("v6", "v6-stable")
            else workflow_path.read_text(encoding="utf-8")
        )
        drift = inspect_installed_caller_drift(
            content, public_workflow_tag=parsed.public_workflow_tag
        )
        if parsed.migrate or parsed.diff:
            migrated, diff_text = migrate_caller_preserving_customizations(
                content, public_workflow_tag=parsed.public_workflow_tag
            )
            written = bool(parsed.write and diff_text)
            if written:
                if drift.target_contract_version == "v6":
                    workflow_path.write_bytes(migrated.encode("utf-8"))
                else:
                    workflow_path.write_text(migrated, encoding="utf-8")
            if parsed.as_json:
                sys.stdout.write(
                    json.dumps(
                        {
                            "drift": drift.to_dict(),
                            "diff": diff_text,
                            "migrated": migrated,
                            "written": written,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                    + "\n"
                )
            elif parsed.diff:
                sys.stdout.write(diff_text)
            elif parsed.write:
                sys.stdout.write(diff_text or f"{WORKFLOW_PATH}: already current\n")
            else:
                sys.stdout.write(migrated)
            if parsed.check and not drift.is_current and not parsed.write:
                return DOCTOR_ACTION_REQUIRED
            return 0
        if parsed.as_json:
            sys.stdout.write(
                json.dumps(drift.to_dict(), indent=2, sort_keys=True) + "\n"
            )
        elif drift.is_current:
            sys.stdout.write(
                f"{WORKFLOW_PATH}: current (contract {drift.contract_version})\n"
            )
        else:
            stale = ", ".join(drift.stale_sections) or "setup_version"
            sys.stdout.write(
                f"{WORKFLOW_PATH}: stale (contract {drift.contract_version}; "
                f"stale={stale})\n"
            )
        return 0 if drift.is_current else DOCTOR_ACTION_REQUIRED
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 2


def main(argv: list[str] | None = None) -> int:
    import secrets

    from review_sensei.outbound_privacy import (
        OutboundPrivacyRefused,
        refuse_opaque_outbound,
    )
    from review_sensei.sanitization import sanitization_scope

    try:
        with (
            sanitization_scope(task_id=f"github-cli:{secrets.token_hex(8)}"),
            _sigterm_as_keyboard_interrupt(),
        ):
            refuse_opaque_outbound()
            return _main(argv)
    except OutboundPrivacyRefused as exc:
        _print_offline_error(exc)
        return 2
    except KeyboardInterrupt:
        print("review-sensei: cancelled", file=sys.stderr)
        return 130


def _workspace(arguments: list[str]) -> int:
    import argparse
    import json
    import os
    from pathlib import Path

    from review_sensei.workspace_checkpoint import (
        WorkspaceContractError,
        inspect_workspace_run,
        resolve_sensei_root,
        review_sensei_capability_matrix,
        verify_read_only_export,
        write_derived_status_views,
    )

    from .v6_workspace_projection import inspect_v6_workspace_offline

    parser = argparse.ArgumentParser(
        prog="review-sensei-github workspace",
        description="Inspect hosted v6 durable workspace projections (read-only).",
    )
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("capabilities")

    p_inspect = sub.add_parser("inspect")
    p_inspect.add_argument("--sensei-dir", action="append", default=None)
    p_inspect.add_argument("--run-namespace", required=True)

    p_offline = sub.add_parser("offline-status")
    p_offline.add_argument("--sensei-dir", action="append", default=None)
    p_offline.add_argument("--run-namespace", required=True)

    p_rebuild = sub.add_parser("rebuild-status")
    p_rebuild.add_argument("--sensei-dir", action="append", default=None)

    p_verify = sub.add_parser("verify-export")
    p_verify.add_argument("--bundle-dir", type=Path, required=True)

    try:
        parsed = parser.parse_args(arguments)
        if parsed.action == "capabilities":
            payload = review_sensei_capability_matrix()
        elif parsed.action == "verify-export":
            payload = verify_read_only_export(parsed.bundle_dir)
        else:
            resolved = resolve_sensei_root(
                explicit_roots=parsed.sensei_dir,
                env=os.environ,
                check_filesystem=True,
            )
            if not resolved["configured"] or resolved["root"] is None:
                raise WorkspaceContractError(
                    "invalid_workspace_root",
                    "No workspace root configured; pass --sensei-dir or SENSEI_DIR.",
                )
            root = resolved["root"]
            if parsed.action == "inspect":
                payload = inspect_workspace_run(root, parsed.run_namespace)
            elif parsed.action == "offline-status":
                payload = inspect_v6_workspace_offline(root, parsed.run_namespace)
            elif parsed.action == "rebuild-status":
                payload = write_derived_status_views(root)
            else:
                raise WorkspaceContractError(
                    "invalid_workspace_contract",
                    f"Unsupported workspace action: {parsed.action}",
                )
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return 0
    except WorkspaceContractError as exc:
        sys.stderr.write(
            json.dumps(
                {"ok": False, "code": exc.code, "error": str(exc)}, sort_keys=True
            )
            + "\n"
        )
        return 2
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 2


def _main(argv: list[str] | None = None) -> int:
    args = _normalize(list(argv) if argv is not None else sys.argv[1:])
    if not args or args[0] in {"-h", "--help"}:
        print(_usage(), file=sys.stderr)
        return 0 if args and args[0] in {"-h", "--help"} else 2
    command, rest = args[0], args[1:]
    if command == "autofix":
        from .autofix_cli import run_autofix

        return run_autofix(rest)
    if command in {"v6-run", "v6-pilot-run"}:
        from .v6_pilot_runner import run_v6_pilot_cli

        try:
            return run_v6_pilot_cli(rest)
        except (OSError, ValueError, ReviewSenseiError) as error:
            print(f"review-sensei: {error}", file=sys.stderr)
            return 1
    if command == "host-plan":
        return run_host_plan(rest)
    if command == "autofix-status":
        from .autofix_status_cli import run_status

        return run_status(rest)
    if command == "check-hosted-routes":
        from .v6_workflow_event import check_hosted_routes

        return check_hosted_routes(rest)
    if command == "resolve-hosted-openrouter":
        return _resolve_openrouter(rest)
    if command == "doctor":
        return _doctor(rest)
    if command == "setup":
        return _setup(rest)
    if command == "workspace":
        return _workspace(rest)
    print(
        f"review-sensei: unknown command {command}",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
