"""ReviewSensei CLI subpackage module."""

# mypy: disable-error-code=override

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from ..baseline import (
    ReviewBaseline,
    reconcile_overflow_review,
)
from ..configuration import (
    ProductConfiguration,
)
from ..errors import ReviewInputError, ReviewSenseiError
from ..failure_observation import (
    exception_kind as _exception_kind,
)
from ..failure_observation import (
    notify_cli_failure as _notify_cli_failure,
)
from ..learnings import (
    LearningStore,
    build_learning_diagnostic_report,
    load_learning_feedback,
    load_repository_learnings,
    summarize_learning_feedback,
)
from ..llm_routing import LLMRouteError, parse_invocation_provider_options
from ..outcomes import (
    ResourceBudget,
    RunOutcome,
)
from ..service import ReviewRun
from ..validation import read_bounded_utf8
from ..work_recovery import WorkRecoveryStore
from .inference_config import (
    _facade,
    _plan_primary_stage_routes,
    apply_profile_limits,
    invocation_limits,
    resolve_review_inference,
)
from .parsers import (
    _assess_delivery_parser,
    _config_parser,
    _doctor_parser,
    _evaluate_convergence_parser,
    _learnings_parser,
    _plan_parser,
    _promotion_parser,
)


def _run_evaluate(args: argparse.Namespace, *, argv: list[str]) -> int:
    from ..evaluation import (
        compare_learning_effect,
        endpoint_scope,
        evaluate_fixture,
        evaluate_live,
        load_corpus,
    )

    if args.mode == "fixture":
        if set(invocation_limits(args)) - {"timeout_seconds"}:
            raise ReviewInputError("operational stage controls require --mode live")
        if args.reasoning is not None or args.provider_options is not None:
            raise ReviewInputError("reasoning options require --mode live")
        if args.allow_live_model:
            raise ReviewInputError("--allow-live-model is only valid with --mode live")
        if args.allow_data_egress:
            raise ReviewInputError("--allow-data-egress is only valid with --mode live")
        corpus = load_corpus(args.corpus)
        if args.compare_learnings:
            store = (
                load_repository_learnings(
                    args.learning_root, directory=args.learning_directory
                )
                if args.learning_root
                else LearningStore()
            )
            selected = store.selectable_entries
            if args.learning_id:
                wanted = set(args.learning_id)
                selected = tuple(entry for entry in selected if entry.id in wanted)
            report = compare_learning_effect(corpus, selected)
            rendered = json.dumps(report, indent=2) + "\n"
            if args.output:
                args.output.write_text(rendered, encoding="utf-8")
            else:
                sys.stdout.write(rendered)
            # The comparison already ran the fixture evaluation with the
            # selected learnings, so adding this flag must not drop the
            # fixture pass/fail contract callers depend on.
            return 0 if report["with_learnings_passed"] else 1
        report = evaluate_fixture(corpus)
    else:
        if args.compare_learnings:
            raise ReviewInputError(
                "--compare-learnings is only valid with --mode fixture"
            )
        if not args.allow_live_model:
            raise ReviewInputError("--mode live requires --allow-live-model")
        if not args.provider_version:
            raise ReviewInputError("--mode live requires --provider-version")
        _facade()._validate_live_profile_gates(args, argv)
        settings, _key = resolve_review_inference(args, argv, stage="evaluation")
        assert args.base_url is not None and settings.model is not None
        scope = endpoint_scope(args.base_url)
        if settings.name == "fixture":
            raise ReviewInputError("--mode live requires a live provider")
        corpus = load_corpus(args.corpus)
        provider = _facade().default_registry().create(settings)
        report = evaluate_live(
            corpus,
            provider,
            provider_version=args.provider_version,
            model=provider.model or settings.model,
            endpoint_scope=scope,
        )
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0 if report["passed"] else 1


def _parse_reproducibility_json(value: str) -> dict[str, object]:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ReviewInputError("reproducibility must be a JSON object") from exc
    if not isinstance(parsed, dict):
        raise ReviewInputError("reproducibility must be a JSON object")
    return parsed


def _load_reproducibility(args: argparse.Namespace) -> dict[str, object]:
    if getattr(args, "reproducibility_file", None) is not None:
        return _parse_reproducibility_json(
            read_bounded_utf8(
                args.reproducibility_file,
                maximum=16 * 1024,
                label="reproducibility",
            )
        )
    return _parse_reproducibility_json(args.reproducibility_json)


def _load_context_document(path: Path, *, label: str) -> dict[str, object]:
    """Load a bounded trusted context document for publication admission."""

    try:
        value = json.loads(read_bounded_utf8(path, maximum=64 * 1024, label=label))
    except json.JSONDecodeError as exc:
        raise ReviewInputError(f"{label} must be a JSON object") from exc
    if not isinstance(value, dict):
        raise ReviewInputError(f"{label} must be a JSON object")
    return value


def _run_promotion(argv: list[str]) -> int:
    from ..evaluation import (
        load_evaluation_report,
        promotion_record_from_reports,
        require_supported_promotion,
        validate_promotion_against_report,
        validate_promotion_record,
    )

    args = _promotion_parser().parse_args(argv)
    reports = [load_evaluation_report(path) for path in args.report]
    if args.command == "emit":
        record = promotion_record_from_reports(
            reports,
            observed_revision=args.observed_revision,
            reproducibility=_load_reproducibility(args),
            evaluated_at=args.evaluated_at,
            rollback_decision=args.rollback_decision,
            status=args.status,
        )
        rendered = json.dumps(record.to_dict(), indent=2) + "\n"
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0
    record = validate_promotion_record(
        json.loads(
            read_bounded_utf8(args.record, maximum=262144, label="promotion record")
        )
    )
    if args.require_supported:
        require_supported_promotion(record, reports)
    else:
        for report in reports:
            validate_promotion_against_report(record, report)
    sys.stdout.write(json.dumps(record.to_dict(), indent=2) + "\n")
    return 0


def _configured_resource_budget(
    budget: ResourceBudget, configuration: ProductConfiguration
) -> ResourceBudget:
    return configuration.advanced.apply_review_budget(budget)


def _work_recovery_from_cli(
    args: argparse.Namespace, configuration: ProductConfiguration
) -> WorkRecoveryStore | None:
    directory = getattr(args, "work_recovery_dir", None)
    key_path = getattr(args, "work_recovery_key_file", None)
    if directory is None and key_path is None:
        return None
    if (
        directory is None
        or key_path is None
        or configuration.advanced.review_work.mode != "unified"
        or configuration.github.artifacts != "diagnostics"
    ):
        raise ReviewInputError(
            "work recovery requires both paths, unified mode and explicit diagnostics artifact policy"
        )
    try:
        if key_path.is_symlink() or (
            os.name == "posix"
            and (
                key_path.stat().st_mode & 0o077 or key_path.stat().st_uid != os.getuid()
            )
        ):
            raise ReviewInputError("work recovery key file must be private")
        with key_path.open("rb") as stream:
            key = stream.read(4097)
        if not 32 <= len(key) <= 4096:
            raise ValueError("key size")
    except (OSError, ValueError):
        raise ReviewInputError(
            "work recovery key file is unavailable or invalid"
        ) from None
    return WorkRecoveryStore(directory, key=key, artifacts="diagnostics")


def _print_offline_error(exc: BaseException) -> None:
    print(f"review-sensei: {exc}", file=sys.stderr)


def _run_doctor_command(arguments: list[str]) -> int:
    args = _doctor_parser().parse_args(arguments)
    try:
        from ..diagnostics import (
            DOCTOR_ACTION_REQUIRED,
            DOCTOR_UNKNOWN,
            render_diagnostic,
            run_doctor,
        )

        report = run_doctor(
            config=args.config,
            stages_dir=args.stages_dir,
            stage_overlays_dir=args.stage_overlays_dir,
            categories_dir=args.categories_dir,
            context_root=args.context_root,
            include_network=args.network,
            review_mode=args.review_mode,
            repository=args.repository,
            profile=args.profile,
            provider=args.provider,
            base_url=args.base_url,
            allow_custom_endpoint=args.allow_custom_endpoint,
            model=args.model,
            api_key_env=args.api_key_env,
            compatibility_manifest=args.compatibility_manifest,
            allow_data_egress=args.allow_data_egress,
            session_ledger=args.session_ledger,
            pull_request=args.pull_request,
            include_session=args.include_session,
        )
        sys.stdout.write(render_diagnostic(report, as_json=args.as_json))
        return (
            DOCTOR_ACTION_REQUIRED
            if report["status"] == "action"
            else DOCTOR_UNKNOWN
            if report["status"] == "unknown"
            else 0
        )
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 2
    except Exception as exc:  # pragma: no cover - unexpected diagnostic failure
        _print_offline_error(
            RuntimeError(f"unexpected diagnostic failure: {type(exc).__name__}")
        )
        return 2


def _run_plan_command(arguments: list[str]) -> int:
    parser = _plan_parser()
    args = parser.parse_args(arguments)
    try:
        if args.diff_inventory_only:
            from ..diff_inventory import build_diff_inventory

            if args.diff is None or not args.as_json:
                raise ReviewInputError(
                    "--diff-inventory-only requires --diff and --json"
                )
            if any(
                value != parser.get_default(name)
                for name, value in vars(args).items()
                if name not in {"diff_inventory_only", "diff", "as_json"}
            ):
                raise ReviewInputError(
                    "--diff-inventory-only accepts only --diff and --json"
                )
            inventory_diff = read_bounded_utf8(
                args.diff,
                maximum=_facade().DEFAULT_REVIEW_LIMITS.max_diff_bytes,
                label="diff",
            )
            output = (
                json.dumps(
                    build_diff_inventory(inventory_diff),
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n"
            )
            if len(output.encode("utf-8")) > min(
                _facade().DEFAULT_REVIEW_LIMITS.max_diff_bytes,
                _facade().DEFAULT_REVIEW_LIMITS.max_result_bytes,
            ):
                raise ReviewInputError("diff inventory exceeds the result size limit")
            sys.stdout.write(output)
            return 0

        from ..diagnostics import build_plan, render_diagnostic

        diff = (
            read_bounded_utf8(
                args.diff,
                maximum=_facade().DEFAULT_REVIEW_LIMITS.max_diff_bytes,
                label="diff",
            )
            if args.diff
            else None
        )
        report = build_plan(
            config=args.config,
            diff=diff,
            repository=args.repository,
            pull_request=args.pull_request,
            title=args.title,
            stages=args.stage,
            profile=args.profile,
            provider=args.provider,
            base_url=args.base_url,
            allow_custom_endpoint=args.allow_custom_endpoint,
            model=args.model,
            api_key_env=args.api_key_env,
            provider_mode=args.provider_mode,
            review_mode=args.review_mode,
            base_sha=args.base_sha,
            head_sha=args.head_sha,
            categories_dir=args.categories_dir,
            session_ledger=args.session_ledger,
        )
        sys.stdout.write(render_diagnostic(report, as_json=args.as_json))
        return 0 if report["status"] == "ready" else 3
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 2
    except Exception as exc:  # pragma: no cover - unexpected diagnostic failure
        _print_offline_error(
            RuntimeError(f"unexpected diagnostic failure: {type(exc).__name__}")
        )
        return 2


def _run_learnings_command(arguments: list[str]) -> int:
    args = _learnings_parser().parse_args(arguments)
    try:
        if args.command == "diagnose":
            store = load_repository_learnings(
                args.learning_root, directory=args.learning_directory
            )
            report = build_learning_diagnostic_report(store)
            if args.as_json:
                sys.stdout.write(json.dumps(report, indent=2) + "\n")
            else:
                diagnostics = report["diagnostics"]
                if not isinstance(diagnostics, list) or not diagnostics:
                    sys.stdout.write("No learning lifecycle diagnostics.\n")
                else:
                    for item in diagnostics:
                        if not isinstance(item, dict):
                            continue
                        related = item.get("related_ids") or []
                        detail = item.get("detail") or ""
                        suffix = f" {detail}".rstrip() if detail else ""
                        related_text = (
                            f" related={','.join(str(value) for value in related)}"
                            if related
                            else ""
                        )
                        sys.stdout.write(
                            f"{item.get('code')} {item.get('entry_id')}"
                            f"{related_text}{suffix}\n"
                        )
                sys.stdout.write(
                    "Diagnostics are advisory; approved entries are unchanged.\n"
                )
            return 0
        records = load_learning_feedback(args.file)
        known_ids: tuple[str, ...] | None = None
        if args.learning_root:
            store = load_repository_learnings(
                args.learning_root, directory=args.learning_directory
            )
            known_ids = tuple(entry.id for entry in store.all_entries)
        summary = summarize_learning_feedback(records, known_learning_ids=known_ids)
        if args.as_json:
            sys.stdout.write(json.dumps(summary, indent=2) + "\n")
        else:
            by_outcome = summary["by_outcome"]
            sys.stdout.write(f"records {summary['record_count']}\n")
            if isinstance(by_outcome, dict):
                for outcome, count in by_outcome.items():
                    sys.stdout.write(f"{outcome} {count}\n")
            without_feedback = summary["known_learning_ids_without_feedback"]
            if summary["known_learning_ids_scope"] == "unset":
                sys.stdout.write(
                    "known learnings without feedback (not enumerated: no "
                    "approved store loaded; pass --learning-root)\n"
                )
            elif isinstance(without_feedback, list):
                # Shown so text readers can tell an empty list apart from an
                # unavailable one.
                sys.stdout.write(
                    "known learnings without feedback "
                    f"{', '.join(str(value) for value in without_feedback) or 'none'}\n"
                )
            sys.stdout.write("Absence of feedback is not approval.\n")
        return 0
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 1


def _asserted_observed_identity(value: object) -> str:
    from ..sequence import UNAVAILABLE_EVIDENCE_IDENTITY

    if not isinstance(value, str) or not value.strip():
        return UNAVAILABLE_EVIDENCE_IDENTITY
    return value


def _run_evaluate_convergence_command(
    arguments: list[str], *, observed_runner: Callable[..., Any] | None = None
) -> int:
    args = _evaluate_convergence_parser().parse_args(arguments)
    try:
        from ..convergence import (
            DEFAULT_REVIEW_MODE,
            resolve_review_convergence_policy,
        )
        from ..sequence import (
            ObservedEvidenceIdentity,
            SequenceStep,
            compare_sequence_policies,
            identity_is_unavailable,
            replay_review_sequence,
        )

        policy = resolve_review_convergence_policy(mode=args.review_mode)
        steps = (
            SequenceStep(
                head_sha="a" * 40,
                blocking_identities=("defect-a", "defect-b"),
                expected_material_finding_ids=("material-a",),
                fixture_material_finding_ids=("material-a",),
                label="initial",
            ),
            SequenceStep(
                head_sha="b" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                # Fixture emits nothing here. material-a is labelled on the
                # initial step only, so dropping that emission fails the gate.
                expected_material_finding_ids=("material-a",),
                fixture_material_finding_ids=(),
                label="verification-emits-nothing",
            ),
            SequenceStep(
                head_sha="c" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                label="second-verification",
            ),
            SequenceStep(
                head_sha="e" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                label="third-verification",
            ),
            SequenceStep(
                head_sha="f" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                label="fourth-verification",
            ),
            SequenceStep(
                head_sha="1" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                label="fifth-verification",
            ),
            SequenceStep(
                head_sha="d" * 40,
                blocking_identities=(),
                independently_approval_eligible=True,
                latest_head_reviewed=True,
                coverage_complete=True,
                label="at-cap",
            ),
        )
        if args.observed and args.compare_default:
            raise ReviewInputError(
                "observed evidence and legacy comparison cannot run in one report"
            )
        if args.observed:
            if observed_runner is None:
                raise ReviewInputError(
                    "observed evidence moved to review-sensei-github evaluate-observed"
                )
            run_observed_review_sequence = observed_runner
            source_identity = _asserted_observed_identity(args.source_identity)
            package_identity = _asserted_observed_identity(args.package_identity)
            workflow_identity = _asserted_observed_identity(args.workflow_identity)
            observed = run_observed_review_sequence(
                steps,
                policy,
                evidence_identity=ObservedEvidenceIdentity(
                    source_identity=source_identity,
                    package_identity=package_identity,
                    workflow_identity=workflow_identity,
                    configuration_digest=policy.digest(),
                    fixture_identity="observed-convergence-fixture-v1",
                    command=(
                        "review-sensei evaluate-convergence --observed "
                        f"--review-mode {policy.mode}"
                    ),
                ),
            )
            payload = observed.to_dict()
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2) + "\n")
            else:
                sys.stdout.write(
                    f"mode={observed.mode} events={len(observed.events)} "
                    f"cutover_status={observed.cutover_status} "
                    f"approval_events={observed.approval_events}\n"
                )
            unavailable_fields = [
                label
                for label, value in (
                    ("source", source_identity),
                    ("package", package_identity),
                    ("workflow", workflow_identity),
                )
                if identity_is_unavailable(value)
            ]
            if unavailable_fields:
                named = ", ".join(unavailable_fields)
                verb = "is" if len(unavailable_fields) == 1 else "are"
                sys.stderr.write(
                    "observed evidence identity unavailable for "
                    f"{named}; cutover_status cannot pass until {named} {verb} "
                    "explicit\n"
                )
            return 0 if observed.cutover_status == "passed" else 1
        report = replay_review_sequence(steps, policy)
        if args.compare_default:
            payload = compare_sequence_policies(steps, proposed=policy)
            if args.as_json:
                sys.stdout.write(json.dumps(payload, indent=2) + "\n")
            else:
                sys.stdout.write(
                    f"default={payload['publication_default']} "
                    f"proposed={report.mode} handoffs={report.handoffs}\n"
                )
            return 0
        if args.as_json:
            sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
        else:
            sys.stdout.write(
                f"mode={report.mode} default={DEFAULT_REVIEW_MODE} "
                f"handoffs={report.handoffs}\n"
            )
        return 0
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 1


def _run_config_command(arguments: list[str]) -> int:
    args = _config_parser().parse_args(arguments)
    try:
        from ..configuration import (
            ConfigurationError,
            customization_directories,
            load_configuration,
            render_configuration,
            render_route_options,
            resolve_inference,
            retired_environment_remedies,
        )
        from ..local_decision_route import resolve_local_decision_route
        from ..providers.profiles import get_provider_profile
        from ..stages import load_stages_with_overlays

        configuration = load_configuration(args.config, include_shared_routing=True)
        decision, decision_model = resolve_local_decision_route(
            configuration, environ=os.environ
        )
        configuration = replace(configuration, decision=decision)
        options = (
            parse_invocation_provider_options(args.provider_options)
            if args.provider_options is not None
            else None
        )
        profile = get_provider_profile(args.profile) if args.profile else None
        if profile and args.provider and not profile.accepts_provider(args.provider):
            raise LLMRouteError(
                "llm_route_incompatible",
                "provider does not match the qualified profile",
            )
        resolved = resolve_inference(
            configuration,
            cli_provider=profile.backend if profile else args.provider,
            cli_model=args.model,
            cli_reasoning=args.reasoning,
            cli_provider_options=options,
            cli_limits=invocation_limits(args),
        )
        if profile is not None:
            resolved = apply_profile_limits(resolved, profile)
        if (
            profile
            and profile.endpoint_scope == "local"
            and decision.enabled
            and decision.provider != "ollama"
        ):
            raise LLMRouteError(
                "llm_route_incompatible",
                "a local-only review profile cannot enable remote decisions",
            )
        if profile and resolved.model != profile.model:
            raise LLMRouteError(
                "llm_route_incompatible",
                "selected model is not qualified for the profile",
            )
        if args.categories_dir and not (args.stages_dir or args.stage_overlays_dir):
            raise ReviewInputError(
                "--categories-dir requires --stages-dir or --stage-overlays-dir"
            )
        stages = load_stages_with_overlays(
            stages_dir=args.stages_dir,
            stage_overlays_dir=args.stage_overlays_dir,
            categories_dir=args.categories_dir,
        )
        routes = _plan_primary_stage_routes(
            configuration,
            stages=stages if stages is not None else _facade().DEFAULT_STAGES,
            backend=resolved.backend,
            model=resolved.model,
            explicit_provider=args.provider,
            explicit_model=args.model,
            explicit_reasoning=args.reasoning,
            explicit_options=options,
            explicit_limits=invocation_limits(args),
            primary_limits=resolved.limits,
            run_profile=args.profile,
            endpoint=resolved.base_url,
        )
        retired = retired_environment_remedies(
            os.environ, include_provider_overrides=False
        )
        if retired:
            detail = "; ".join(
                f"{name} ({replacement})" for name, replacement in retired
            )
            raise ConfigurationError(
                f"retired settings have no effect: {detail}. Move them into "
                f"{configuration.source or '.reviewsensei.yml'}",
                source="environment",
            )
        customization = customization_directories(configuration)
        if args.command == "validate":
            print(
                "configuration valid: "
                f"{configuration.source or 'none (environment or explicit input)'} "
                f"(schema {configuration.schema}); backend {resolved.backend}; "
                f"model {resolved.model}"
            )
            return 0
        sys.stdout.write(
            render_configuration(
                configuration,
                resolved,
                explain=bool(getattr(args, "explain", False)),
                customization=customization,
            )
        )
        if args.explain:
            from ..providers.native_cli import NATIVE_CLI_BACKENDS, NativeCLIBinding

            if resolved.backend in NATIVE_CLI_BACKENDS:
                print(
                    f"native CLI host binding: {NativeCLIBinding.preview(resolved.backend, os.environ)}"
                )
        if args.explain and decision_model is not None:
            print(f"decision model: {decision_model.value} [{decision_model.detail}]")
        for name, route in routes.items():
            detail = f" [{route.source_of('model').detail}]" if args.explain else ""
            print(
                f"discovery {json.dumps(name)}: {route.backend} / {route.model}{detail}"
            )
            for line in render_route_options(
                route, explain=args.explain, configuration=configuration
            ):
                print(line)
        return 0
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 2


def _run_envelope_command(arguments: list[str]) -> int:
    import argparse

    from ..review_envelopes import (
        validate_review_request_envelope,
        validate_review_result_envelope,
        verify_installed_inventory_capability,
    )

    parser = argparse.ArgumentParser(
        prog="review-sensei envelope",
        description="Validate sensei.review.request/1.0 and sensei.review/1.0 envelopes offline (no inference).",
    )
    parser.add_argument(
        "kind",
        choices=("request", "result", "capability"),
    )
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--request", type=Path, default=None)
    args = parser.parse_args(arguments)
    try:
        payload = json.loads(args.input.read_text(encoding="utf-8"))
        if args.kind == "request":
            out = validate_review_request_envelope(payload)
        elif args.kind == "result":
            if args.request is None:
                raise ReviewInputError(
                    "--request is required when validating a result envelope"
                )
            req = json.loads(args.request.read_text(encoding="utf-8"))
            out = validate_review_result_envelope(payload, request_envelope=req)
        else:
            out = verify_installed_inventory_capability(payload)
        sys.stdout.write(
            json.dumps({"ok": True, "kind": args.kind, "data": out}, sort_keys=True)
            + "\n"
        )
        return 0
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        _print_offline_error(exc)
        return 2


def _run_assess_delivery_command(arguments: list[str]) -> int:
    import hashlib

    from ..delivery_integrity import (
        assess_delivery_integrity,
        build_delivery_integrity_receipt,
        build_git_diff_tree_inventory,
        render_delivery_assessment,
        replay_delivery_integrity_assessment,
    )

    max_json_bytes = 4 * 1024 * 1024
    parser = _assess_delivery_parser()
    args = parser.parse_args(arguments)

    def _read_bounded_bytes(path: Path, *, label: str) -> bytes:
        try:
            with path.open("rb") as handle:
                raw = handle.read(max_json_bytes + 1)
        except OSError as exc:
            raise ReviewInputError(
                f"failed to read {label} ({type(exc).__name__})"
            ) from exc
        if len(raw) > max_json_bytes:
            raise ReviewInputError(
                f"{label} exceeds maximum JSON input size ({max_json_bytes} bytes)"
            )
        return raw

    def _load_json_with_bytes(path: Path, *, label: str) -> tuple[Any, bytes]:
        raw = _read_bounded_bytes(path, label=label)
        try:
            text = raw.decode("utf-8")
            parsed = json.loads(text)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ReviewInputError(
                f"failed to parse {label} as UTF-8 JSON ({type(exc).__name__})"
            ) from exc
        return parsed, raw

    def _load_json(path: Path, *, label: str) -> Any:
        parsed, _ = _load_json_with_bytes(path, label=label)
        return parsed

    try:
        inventory = build_git_diff_tree_inventory(
            args.repo,
            base_sha=args.base,
            head_sha=args.head,
            include_working_tree=bool(args.include_working_tree),
        )

        contract = _load_json(args.contract, label="contract")
        if not isinstance(contract, dict):
            raise ReviewInputError("contract must be a JSON object")

        claims_list: list[Mapping[str, Any]] = []
        if args.claims is not None:
            raw_claims = _load_json(args.claims, label="claims")
            if isinstance(raw_claims, list):
                claims_list = raw_claims
            elif isinstance(raw_claims, dict) and isinstance(
                raw_claims.get("claims"), list
            ):
                claims_list = raw_claims["claims"]
            else:
                raise ReviewInputError(
                    "claims must be a JSON array or an object with a 'claims' array"
                )

        ci_list = [
            _load_json(path, label="ci-receipt") for path in (args.ci_receipts or [])
        ]
        qa_list: list[Mapping[str, Any]] = []
        if args.qa_export is not None:
            export_doc, export_raw = _load_json_with_bytes(
                args.qa_export, label="qa-export"
            )
            export_raw_sha256 = hashlib.sha256(export_raw).hexdigest()
            report_doc = (
                _load_json(args.qa_report, label="qa-report")
                if args.qa_report is not None
                else None
            )
            build_receipt = (
                _load_json(args.build_receipt, label="build-receipt")
                if args.build_receipt is not None
                else None
            )
            qa_list.append(
                {
                    "export_doc": export_doc,
                    "report_doc": report_doc,
                    "build_receipt": build_receipt,
                    "raw_export_sha256": export_raw_sha256,
                    "expected_export_sha256": args.qa_export_sha256,
                }
            )
        review_doc = (
            _load_json(args.review_receipt, label="review-receipt")
            if args.review_receipt is not None
            else None
        )
        pstack_list = [
            _load_json(path, label="pstack-receipt")
            for path in (args.pstack_receipts or [])
        ]

        assessment = assess_delivery_integrity(
            contract=contract,
            inventory=inventory,
            claims=claims_list,
            ci_receipts=ci_list,
            qa_receipts=qa_list,
            review_receipt=review_doc,
            pstack_receipts=pstack_list,
        )

        if args.prior_receipt is not None:
            prior = _load_json(args.prior_receipt, label="prior-receipt")
            replay_delivery_integrity_assessment(
                assessment,
                prior,
                expected_head_sha=inventory["head_sha"],
            )

        receipt = build_delivery_integrity_receipt(
            assessment,
            operation_id=f"assess-delivery:{inventory['head_sha']}",
            attempt_id="replayed" if args.prior_receipt is not None else "attempt-1",
        )
        if args.prior_receipt is not None:
            receipt["status"] = "replayed"
        if args.receipt_output is not None:
            args.receipt_output.parent.mkdir(parents=True, exist_ok=True)
            args.receipt_output.write_text(
                json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

        rendered = render_delivery_assessment(assessment, fmt=args.format)
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)

        if assessment["verdict"] == "supported" and assessment["approval_eligible"]:
            return 0
        if assessment["verdict"] == "changes_requested":
            return 1
        return 2
    except (OSError, ValueError, TypeError, ReviewSenseiError) as exc:
        if args.format == "json":
            from ..delivery_integrity import _safe_token

            sys.stderr.write(
                json.dumps(
                    {"ok": False, "error": _safe_token(str(exc), max_len=256)},
                    sort_keys=True,
                )
                + "\n"
            )
        else:
            _print_offline_error(exc)
        return 2


def _run_workspace_command(argv: list[str]) -> int:
    from ..workspace_checkpoint import (
        WorkspaceContractError,
        adopt_local_session,
        export_read_only_bundle,
        inspect_workspace_run,
        resolve_sensei_root,
        review_sensei_capability_matrix,
        rollback_workspace_adoption,
        verify_read_only_export,
        write_derived_status_views,
    )

    parser = argparse.ArgumentParser(
        prog="review-sensei workspace",
        description="Inspect and manage ReviewSensei durable workspace v1 projections.",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_resolve = sub.add_parser("resolve")
    p_resolve.add_argument("--sensei-dir", action="append", default=None)
    p_resolve.add_argument("--config", type=Path, default=None)

    sub.add_parser("capabilities")

    p_adopt = sub.add_parser("adopt")
    p_adopt.add_argument("--sensei-dir", action="append", default=None)
    p_adopt.add_argument("--config", type=Path, default=None)
    p_adopt.add_argument("--workspace-id", default=None)
    p_adopt.add_argument("--ledger-root", type=Path, required=True)
    p_adopt.add_argument("--repository", required=True)
    p_adopt.add_argument("--pull-request", type=int, required=True)
    p_adopt.add_argument("--head-sha", required=True)
    p_adopt.add_argument("--base-sha", default=None)
    p_adopt.add_argument("--native-run-id", default=None)
    p_adopt.add_argument("--story-id", default=None)

    p_rollback = sub.add_parser("rollback")
    p_rollback.add_argument("--sensei-dir", action="append", default=None)
    p_rollback.add_argument("--config", type=Path, default=None)
    p_rollback.add_argument("--run-namespace", required=True)

    p_inspect = sub.add_parser("inspect")
    p_inspect.add_argument("--sensei-dir", action="append", default=None)
    p_inspect.add_argument("--config", type=Path, default=None)
    p_inspect.add_argument("--run-namespace", required=True)

    p_rebuild = sub.add_parser("rebuild-status")
    p_rebuild.add_argument("--sensei-dir", action="append", default=None)
    p_rebuild.add_argument("--config", type=Path, default=None)

    p_export = sub.add_parser("export-readonly")
    p_export.add_argument("--sensei-dir", action="append", default=None)
    p_export.add_argument("--config", type=Path, default=None)
    p_export.add_argument("--run-namespace", required=True)
    p_export.add_argument("--output-dir", type=Path, required=True)

    p_verify = sub.add_parser("verify-export")
    p_verify.add_argument("--bundle-dir", type=Path, required=True)

    p_transport = sub.add_parser("inspect-transport", allow_abbrev=False)
    for option in (
        "journal",
        "dispatch-grant",
        "snapshot",
        "snapshot-grant",
        "selection",
    ):
        p_transport.add_argument("--" + option, type=Path, required=True)
    p_transport.add_argument("--selection-digest", required=True)
    p_transport.add_argument("--approved-policy", required=True)
    p_transport.add_argument("--repo", action="append", default=[], metavar="ID=DIR")

    try:
        args = parser.parse_args(argv)
        if args.action == "capabilities":
            payload: Any = review_sensei_capability_matrix()
        elif args.action == "verify-export":
            payload = verify_read_only_export(args.bundle_dir)
        elif args.action == "inspect-transport":
            from .transport_checkpoint import inspect_transport

            return inspect_transport(args)
        else:
            resolved = resolve_sensei_root(
                explicit_roots=args.sensei_dir,
                env=os.environ,
                config_path=args.config,
                check_filesystem=True,
            )
            if args.action == "resolve":
                payload = resolved
            else:
                if not resolved["configured"] or resolved["root"] is None:
                    raise WorkspaceContractError(
                        "invalid_workspace_root",
                        "No workspace root configured; pass --sensei-dir, SENSEI_DIR, or workspace.root.",
                    )
                root = resolved["root"]
                if args.action == "adopt":
                    payload = adopt_local_session(
                        root,
                        ledger_root=args.ledger_root,
                        repository=args.repository,
                        pull_request=args.pull_request,
                        head_sha=args.head_sha,
                        base_sha=args.base_sha,
                        workspace_id=args.workspace_id,
                        native_run_id=args.native_run_id,
                        story_id=args.story_id,
                    )
                elif args.action == "rollback":
                    payload = rollback_workspace_adoption(root, args.run_namespace)
                elif args.action == "inspect":
                    payload = inspect_workspace_run(root, args.run_namespace)
                elif args.action == "rebuild-status":
                    payload = write_derived_status_views(root)
                elif args.action == "export-readonly":
                    payload = export_read_only_bundle(
                        root, args.run_namespace, args.output_dir
                    )
                else:
                    raise WorkspaceContractError(
                        "invalid_workspace_contract",
                        f"Unsupported workspace action: {args.action}",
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
        sys.stderr.write(
            json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n"
        )
        return 2


_OFFLINE_COMMANDS = {
    "doctor": _run_doctor_command,
    "plan": _run_plan_command,
    "learnings": _run_learnings_command,
    "evaluate-convergence": _run_evaluate_convergence_command,
    "envelope": _run_envelope_command,
    "assess-delivery": _run_assess_delivery_command,
    "workspace": _run_workspace_command,
}


def _configure_standard_streams() -> None:
    """Write UTF-8 to stdout and stderr whatever codec the platform chose."""

    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            # Windows pipes default to a legacy locale codec (cp1252) that
            # cannot encode the emoji markers in rendered markdown.
            reconfigure(encoding="utf-8")
        except (OSError, ValueError):
            continue


def _reconcile_hosted_result(
    service: object,
    *,
    admission_baseline: object,
    verification_scope: object,
    convergence_policy: object | None = None,
    changed_lines: Mapping[str, frozenset[int]] | None = None,
    deleted_lines: Mapping[str, frozenset[int]] | None = None,
    current_key: Any = None,
    changed_paths: tuple[str, ...] = (),
    prior_partial: object | None = None,
) -> object:
    """Reconcile prior obligations and freeze trusted verdict before retention."""

    from ..convergence import ReviewConvergencePolicy, admit_review_result
    from ..models import ReviewResult
    from ..review_verdict import (
        ReviewVerdict,
        bind_review_verdict,
        comment_admission,
        comment_selection_digest,
    )

    def adjust(run: object) -> object:
        result = getattr(run, "result", None)
        if not isinstance(result, ReviewResult):
            return run
        reconciled = result
        coverage = getattr(verification_scope, "coverage_mode", None)
        baseline = (
            admission_baseline
            if isinstance(admission_baseline, ReviewBaseline)
            else None
        )
        if (
            isinstance(convergence_policy, ReviewConvergencePolicy)
            and convergence_policy.quality == "high-signal"
            and baseline is not None
        ):
            coverage = "full" if coverage in {None, "incremental"} else coverage
        if baseline is not None and (
            coverage in {"incremental", "fallback-full"}
            or coverage == "full"
            and isinstance(convergence_policy, ReviewConvergencePolicy)
            and convergence_policy.quality == "high-signal"
        ):
            reconciled = reconcile_overflow_review(
                result,
                baseline,
                coverage_mode=coverage,
                retain_matched_obligations=isinstance(
                    convergence_policy, ReviewConvergencePolicy
                )
                and convergence_policy.quality == "high-signal",
            )
        if (
            isinstance(convergence_policy, ReviewConvergencePolicy)
            and convergence_policy.quality == "high-signal"
        ):
            reconciled = admit_review_result(
                reconciled,
                convergence_policy,
                baseline=baseline,
                current_key=current_key,
                changed_paths=changed_paths,
                changed_lines=changed_lines,
                deleted_lines=deleted_lines,
            )
            if (
                isinstance(prior_partial, ReviewResult)
                and prior_partial.review_verdict is not None
            ):
                prior = prior_partial.review_verdict
                prior.require_policy(convergence_policy)
                current = reconciled.review_verdict
                if current is not None:
                    current.require_policy(convergence_policy)
                reconciled = replace(
                    reconciled,
                    review_verdict=ReviewVerdict(
                        convergence_policy.digest(),
                        comment_selection_digest(reconciled.comments),
                        prior.unselected_blocking_defect
                        or bool(current and current.unselected_blocking_defect),
                        prior.unselected_human_decision
                        or bool(current and current.unselected_human_decision),
                        selected_admission=comment_admission(reconciled.comments),
                    ),
                )
            reconciled = bind_review_verdict(reconciled, policy=convergence_policy)
        if reconciled is result:
            return run
        status, diagnostic = service._run_outcome_for_result(reconciled)  # type: ignore[attr-defined]
        return replace(
            run,  # type: ignore[type-var]
            result=reconciled,
            outcome=replace(run.outcome, status=status, diagnostic=diagnostic),  # type: ignore[attr-defined]
        )

    return adjust


def _run_review_provider(
    service: object, request: object, **kwargs: object
) -> ReviewRun:
    """Call the provider, or replay an accepted Actions attempt.

    The operation entry runs only for a hosted session ledger when the policy
    is enabled and this process has an Actions run id and App id. Every other
    caller keeps the existing provider call.
    """

    hosted = kwargs.pop("hosted_session_ledger", False)
    operation_entry = kwargs.pop("operation_entry", "disabled")
    for hosted_key in ("ledger", "repository", "repository_id", "pull_request"):
        kwargs.pop(hosted_key, None)
    supplied_reservation = kwargs.pop("analysis_reservation_id", None)
    # This engine provider does not accept a reservation argument. Reject an
    # empty or non-string value here so a caller cannot smuggle one through.
    # A real reservation is applied by the hosted provider, not by dropping it.
    if supplied_reservation is not None and (
        not isinstance(supplied_reservation, str) or not supplied_reservation.strip()
    ):
        raise ReviewInputError("analysis reservation id must be a non-empty string")
    adjust = kwargs.pop("adjust", None)
    if hosted is True and operation_entry == "enabled":
        raise ReviewInputError("Actions operation entry requires review-sensei-github")

    def produced() -> ReviewRun:
        run = service.run(request, **kwargs)  # type: ignore[attr-defined]
        admission = getattr(run, "context_admission", None)
        if admission:
            print(
                "review-sensei: context-admission "
                + json.dumps(admission, ensure_ascii=True, sort_keys=True),
                file=sys.stderr,
            )
        if callable(adjust):
            run = adjust(run)
        if not isinstance(run, ReviewRun):
            raise ReviewInputError("review provider returned an invalid result")
        return run

    return produced()


_MOVED_TO_GITHUB_CLI = frozenset(
    {"github", "host-plan", "resolve-hosted-openrouter", "setup", "autofix"}
)


def _report_broker_failure(error: BaseException, args: argparse.Namespace) -> bool:
    """Render a catalogued broker failure without importing the hosted package."""

    from ..broker_diagnostics import exception_broker_diagnostic

    diagnostic = exception_broker_diagnostic(error)
    if diagnostic is None:
        return False
    transient = type(error).__name__ == "GitHubHTTPTransientError"
    token = "broker_temporarily_unavailable" if transient else "broker_rejected"
    print(f"review-sensei: {diagnostic.message()}", file=sys.stderr)
    print(f"review-sensei: reason={token}", file=sys.stderr)
    try:
        _facade().emit_host_outcome(
            RunOutcome(
                status="action_required",
                diagnostic=token,
                stage_summary=diagnostic.metadata(),
            ),
            output_path=getattr(args, "outcome", None),
        )
    except (OSError, ValueError, ReviewSenseiError):
        print("review-sensei: broker diagnostic output unavailable", file=sys.stderr)
    return True


def _delegate_moved_command(args_list: list[str]) -> int:
    """Run a command that now lives in review-sensei-github.

    The engine does not import that package. A missing install surfaces as
    the subprocess failure.
    """

    forwarded = list(args_list)
    if forwarded and forwarded[0] == "github":
        forwarded = forwarded[1:]
    if not forwarded:
        forwarded = ["--help"]
    if forwarded[0] == "autofix":
        # Never import a GitHub adapter from the invoking checkout. Only
        # this optional feature requires the matching installed wheels.
        reader = "REVIEWSENSEI_AUTOFIX_READ_TOKEN"
        env = {"PATH": os.defpath}
        if reader in os.environ:
            env[reader] = os.environ[reader]
        return int(
            _facade()
            .subprocess.run(
                [sys.executable, "-I", "-B", "-m", "review_sensei_github", *forwarded],
                check=False,
                env=env,
            )
            .returncode
        )
    # Always a subprocess. An in-process call would depend on whether some
    # earlier import had already loaded the hosted CLI, and patches in the
    # parent would not apply to a child the same way.
    print(
        "review-sensei: this command moved to review-sensei-github",
        file=sys.stderr,
    )
    completed = _facade().subprocess.run(
        [sys.executable, "-m", "review_sensei_github", *forwarded],
        check=False,
    )
    return int(completed.returncode)


def _note_cleanup_failure(primary: BaseException, cleanup: BaseException) -> None:
    _notify_cli_failure(primary, cleanup)
    try:
        primary.add_note(
            "analysis reservation cleanup failed: kind=" + _exception_kind(cleanup)
        )
    except BaseException:
        pass


def _print_cli_error(*messages: object) -> None:
    try:
        print(*messages, file=sys.stderr)
    except BaseException:
        pass


def _sigterm_as_keyboard_interrupt():
    """Context manager: deliver SIGTERM as KeyboardInterrupt.

    GitHub Actions cancellation escalates to SIGTERM, whose default action
    kills the process before reservation cleanup can run. Raising
    KeyboardInterrupt unwinds through the same cleanup as SIGINT. Outside
    the main thread (or on platforms without SIGTERM) this is a no-op.
    """

    import signal
    from contextlib import ExitStack, contextmanager

    from .._cancellation import request_interrupt

    @contextmanager
    def _manager():
        if not hasattr(signal, "SIGTERM"):
            yield
            return

        def _raise_interrupt(signum, frame):
            request_interrupt()

        with ExitStack() as restore:
            try:
                previous = signal.signal(signal.SIGTERM, _raise_interrupt)
                restore.callback(signal.signal, signal.SIGTERM, previous)
                # Preserve an embedding caller's ignored or custom SIGINT.
                if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
                    previous = signal.signal(signal.SIGINT, _raise_interrupt)
                    restore.callback(signal.signal, signal.SIGINT, previous)
            except (ValueError, OSError):
                # Signal registration is unavailable outside the main thread.
                restore.close()
            yield

    return _manager()
