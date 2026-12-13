"""Frozen parity and cold-resume tests for the V6 primary diff planner extraction."""

from __future__ import annotations

import base64
import json
import os
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import urlsplit

from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_fresh_analysis import (
    V6FreshAnalysisContext,
    _decision_whole_diff_paths,
    _pack_units_into_planned_batches,
    _split_and_group_diff_units,
    prepare_v6_fresh_analysis_context,
)
from review_sensei_github.v6_recovery_engine import (
    MutationSanityBound,
    RecoveryCompleted,
    RecoveryRequest,
    V6RecoveryEngine,
    _checkpoint_context,
    _CollectedLedger,
)
from review_sensei_github.v6_recovery_ledger import (
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanManifestRecord,
    BatchPlanPartRecord,
    BatchPlanRecord,
    WriterOwnershipProof,
    _to_json_compatible,
    canonical_sha256,
    extract_v6_record_markers,
    record_to_dict,
)
from review_sensei_github.v6_remaining_review import (
    compute_plan_content_sha256,
    inspect_retained_batch_coverage,
    reconstruct_split_batch_plan,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.budgets import ReviewWorkBudgets
from review_sensei.errors import ReviewInputError
from review_sensei.evidence import EvidenceSnapshot
from review_sensei.models import ProviderResponse
from review_sensei.service import DEFAULT_STAGES, ReviewService
from tests.github.test_v6_fresh_analysis_fidelity import _GitTransport
from tests.github.test_v6_one_writer_runner import (
    APP_ID,
    BOT_LOGIN,
    BOT_USER_ID,
    PR_NUMBER,
    REPO_ID,
    _make_owner_record,
    _ScriptedTransport,
    _SimulatedPRSurface,
)

GOLDEN_PATH = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "v6-primary-diff-planner-golden.json"
)
SLOT_PARITY = f"v6-pr:github.com:{APP_ID}:9902:{REPO_ID}:{PR_NUMBER}"


def _load_golden() -> dict[str, Any]:
    return json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))


class _GoldenCompareTransport(_GitTransport):
    """In-memory GitHub transport hydrated directly from frozen Scenario C git objects."""

    def __init__(self, scenario_c: dict[str, Any]) -> None:
        trees = {
            (key.rsplit("|", 1)[0], key.rsplit("|", 1)[1] == "1"): payload
            for key, payload in scenario_c["trees"].items()
        }
        blobs = {
            sha: base64.b64decode(b64) for sha, b64 in scenario_c["blobs_b64"].items()
        }
        super().__init__(
            commits=scenario_c["commits"],
            trees=trees,
            blobs=blobs,
            pr_base_sha=scenario_c["base_sha"],
            pr_head_sha=scenario_c["head_sha"],
            merge_base_sha=scenario_c["base_sha"],
        )
        self.owner = scenario_c["owner"]
        self.repo = scenario_c["repo"]
        self.repository_id = scenario_c["repository_id"]
        self.pull_request = scenario_c["pull_request"]
        self.compare_files = scenario_c["compare_files"]
        self.compare_diff = scenario_c["compare_diff"]

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, dict[str, str], Any]:
        del method, body, timeout_seconds
        parsed = urlsplit(path)
        prefix = f"/repos/{self.owner}/{self.repo}"
        if parsed.path == f"{prefix}/issues/{self.pull_request}/comments":
            return 200, {}, []
        if parsed.path == f"{prefix}/pulls/{self.pull_request}":
            return (
                200,
                {},
                {
                    "number": self.pull_request,
                    "title": "Fidelity test PR",
                    "state": "open",
                    "head": {"sha": self.pr_head_sha},
                    "base": {
                        "sha": self.pr_base_sha,
                        "repo": {"id": self.repository_id},
                    },
                },
            )
        if parsed.path.startswith(f"{prefix}/compare/"):
            accept = (headers or {}).get("Accept", "")
            if "v3.diff" in accept:
                return 200, {}, self.compare_diff
            return (
                200,
                {},
                {
                    "merge_base_commit": {"sha": self.merge_base_sha},
                    "files": list(self.compare_files),
                },
            )
        if parsed.path.startswith(f"{prefix}/git/commits/"):
            sha = parsed.path.rsplit("/", 1)[-1]
            commit = self.commits.get(sha)
            return (
                (200, {}, dict(commit))
                if commit is not None
                else (404, {}, {"message": "Not Found"})
            )
        if parsed.path.startswith(f"{prefix}/git/trees/"):
            from urllib.parse import parse_qs

            sha = parsed.path.rsplit("/", 1)[-1]
            recursive = parse_qs(parsed.query).get("recursive", ["0"])[0] == "1"
            tree = self.trees.get((sha, recursive)) or (
                self.trees.get((sha, False)) if recursive else None
            )
            return (
                (200, {}, dict(tree))
                if tree is not None
                else (404, {}, {"message": "Not Found"})
            )
        if parsed.path.startswith(f"{prefix}/git/blobs/"):
            sha = parsed.path.rsplit("/", 1)[-1]
            blob = self.blobs.get(sha)
            if blob is None:
                return 404, {}, {"message": "Not Found"}
            return (
                200,
                {},
                {
                    "sha": sha,
                    "size": len(blob),
                    "encoding": "base64",
                    "content": base64.b64encode(blob).decode("ascii"),
                },
            )
        return 404, {}, {"message": "Not Found"}


def _ledger_comments_from_markers(markers: list[str]) -> list[dict[str, Any]]:
    return [
        {
            "id": 1000 + idx,
            "body": marker,
            "user": {"type": "Bot", "id": BOT_USER_ID, "login": BOT_LOGIN},
            "performed_via_github_app": {"id": APP_ID},
            "created_at": f"2026-12-01T00:0{idx}:00Z",
        }
        for idx, marker in enumerate(markers)
    ]


def _collected_ledger_from_comments(
    comments: list[dict[str, Any]],
) -> _CollectedLedger:
    records = [rec for c in comments for rec in extract_v6_record_markers(c["body"])]
    return _CollectedLedger(
        owners=(),
        intents=(),
        receipts=(),
        non_submissions=(),
        holds=(),
        unresolved_results=(),
        hints=(),
        app_marker_comments=(),
        review_writers={},
        anchor_comment_id=None,
        comment_ids_by_record_id={},
        owner_comment_ids_by_generation={},
        batch_plans=tuple(r for r in records if isinstance(r, BatchPlanRecord)),
        batch_plan_parts=tuple(
            r for r in records if isinstance(r, BatchPlanPartRecord)
        ),
        batch_plan_manifests=tuple(
            r for r in records if isinstance(r, BatchPlanManifestRecord)
        ),
        batch_dispatches=tuple(
            r for r in records if isinstance(r, BatchDispatchRecord)
        ),
        batch_attempts=tuple(r for r in records if isinstance(r, BatchAttemptRecord)),
        batch_outputs=tuple(r for r in records if isinstance(r, BatchOutputRecord)),
    )


class V6PrimaryDiffPlannerParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.golden = _load_golden()

    def _hydrate_scenario_c_context(
        self,
        *,
        service_override: Any | None = None,
        max_provider_calls: int | None = None,
        batch_prompt_bytes: int | None = None,
        instructions: str | None = None,
    ) -> V6FreshAnalysisContext:
        sc = self.golden["scenario_c"]
        params = sc["params"]
        transport = _GoldenCompareTransport(sc)
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}, clear=False):
            ctx = prepare_v6_fresh_analysis_context(
                owner=sc["owner"],
                repo=sc["repo"],
                pull_request=sc["pull_request"],
                head_sha=sc["head_sha"],
                workflow_token_transport=transport,
                repository_id=sc["repository_id"],
                granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                provider=params["provider"],
                model=params["model"],
                allow_custom_endpoint=True,
                batch_max_bytes=params["batch_max_bytes"],
                batch_max_files=params["batch_max_files"],
                batch_max_hunks=params["batch_max_hunks"],
                batch_prompt_bytes=(
                    batch_prompt_bytes
                    if batch_prompt_bytes is not None
                    else params["batch_prompt_bytes"]
                ),
                instructions=(
                    instructions if instructions is not None else params["instructions"]
                ),
            )
        if service_override is not None:
            ctx = replace(ctx, service=service_override)
        if max_provider_calls is not None:
            ctx = replace(ctx, max_provider_calls=max_provider_calls)
        return ctx

    def test_scenario_a_ordinary_unicode_rename_pairing_and_hunkless_parity(
        self,
    ) -> None:
        sa = self.golden["scenario_a"]
        snap = EvidenceSnapshot(**sa["snapshot"])
        lim = sa["limits"]
        measure = lambda d: len(d.encode("utf-8")) + lim["measure_overhead"]  # noqa: E731

        units, sub_hunks_by_parent, unsupported_by_path = _split_and_group_diff_units(
            sa["text_diffs"],
            snapshot=snap,
            batch_max_bytes=lim["batch_max_bytes"],
            batch_max_hunks=lim["batch_max_hunks"],
            prompt_ceiling_bytes=lim["prompt_ceiling_bytes"],
            measure_prompt_fn=measure,
        )
        batches = _pack_units_into_planned_batches(
            units,
            batch_max_bytes=lim["batch_max_bytes"],
            batch_max_files=lim["batch_max_files"],
            batch_max_hunks=lim["batch_max_hunks"],
            prompt_ceiling_bytes=lim["prompt_ceiling_bytes"],
            measure_prompt_fn=measure,
        )

        self.assertEqual([u.hunk_id for u in units], sa["unit_hunk_ids"])
        self.assertEqual([list(u.group_key) for u in units], sa["unit_group_keys"])
        self.assertEqual(
            {k: list(v) for k, v in sub_hunks_by_parent.items()},
            sa["sub_hunks_by_parent"],
        )
        self.assertEqual(
            {
                k: {
                    "parent_hunk_ids": list(v.parent_hunk_ids),
                    "unsupported_hunks": list(v.unsupported_hunks),
                }
                for k, v in unsupported_by_path.items()
            },
            sa["unsupported_by_path"],
        )
        self.assertEqual([b.to_plan_dict() for b in batches], sa["batches"])
        self.assertEqual([b.diff_text for b in batches], sa["batch_diff_texts"])

        non_text = tuple(
            {
                "path": path,
                "status": "unsupported",
                "disposition": "unsupported",
                "reason": (
                    "hunk_exceeds_review_limit"
                    if gap.unsupported_hunks
                    else "file_exceeds_review_limit"
                ),
                "hunk_ids": [u["hunk_id"] for u in gap.unsupported_hunks],
                "unsupported_hunks": gap.unsupported_hunks,
            }
            for path, gap in sorted(unsupported_by_path.items())
        )
        self.assertEqual(_to_json_compatible(list(non_text)), sa["non_text_changes"])

        inv_sha = canonical_sha256(
            {"units": [u.hunk_id for u in units], "non_text": list(non_text)}
        )
        self.assertEqual(inv_sha, sa["inventory_sha256"])

        plan_rec = BatchPlanRecord(
            record_id=sa["plan_record"]["record_id"],
            operation_id=sa["plan_record"]["operation_id"],
            base_sha=sa["plan_record"]["base_sha"],
            merge_base_sha=sa["plan_record"]["merge_base_sha"],
            pr_head_sha=sa["plan_record"]["pr_head_sha"],
            inventory_sha256=inv_sha,
            policy_digest=sa["plan_record"]["policy_digest"],
            configuration_digest=sa["plan_record"]["configuration_digest"],
            max_provider_calls=sa["plan_record"]["max_provider_calls"],
            batches=tuple(b.to_plan_dict() for b in batches),
            non_text_changes=_to_json_compatible(list(non_text)),
        )
        self.assertEqual(
            _to_json_compatible(record_to_dict(plan_rec)), sa["plan_record"]
        )
        self.assertEqual(
            canonical_sha256(record_to_dict(plan_rec)), sa["record_plan_sha"]
        )
        self.assertEqual(
            compute_plan_content_sha256(
                base_sha=plan_rec.base_sha,
                merge_base_sha=plan_rec.merge_base_sha,
                pr_head_sha=plan_rec.pr_head_sha,
                inventory_sha256=inv_sha,
                policy_digest=plan_rec.policy_digest,
                configuration_digest=plan_rec.configuration_digest,
                batches=plan_rec.batches,
                non_text_changes=plan_rec.non_text_changes,
            ),
            sa["content_plan_sha"],
        )

    def test_scenario_b_subdivision_fragment_boundaries_and_incomplete_parents(
        self,
    ) -> None:
        sb = self.golden["scenario_b"]
        snap = EvidenceSnapshot(**sb["snapshot"])
        lim = sb["limits"]
        measure = lambda d: len(d.encode("utf-8")) + lim["measure_overhead"]  # noqa: E731

        units, sub_hunks_by_parent, unsupported_by_path = _split_and_group_diff_units(
            sb["text_diffs"],
            snapshot=snap,
            batch_max_bytes=lim["batch_max_bytes"],
            batch_max_hunks=lim["batch_max_hunks"],
            prompt_ceiling_bytes=lim["prompt_ceiling_bytes"],
            measure_prompt_fn=measure,
        )
        batches = _pack_units_into_planned_batches(
            units,
            batch_max_bytes=lim["batch_max_bytes"],
            batch_max_files=lim["batch_max_files"],
            batch_max_hunks=lim["batch_max_hunks"],
            prompt_ceiling_bytes=lim["prompt_ceiling_bytes"],
            measure_prompt_fn=measure,
        )

        self.assertEqual([u.hunk_id for u in units], sb["unit_hunk_ids"])
        self.assertEqual(
            {k: list(v) for k, v in sub_hunks_by_parent.items()},
            sb["sub_hunks_by_parent"],
        )
        self.assertEqual(
            {
                k: {
                    "parent_hunk_ids": list(v.parent_hunk_ids),
                    "unsupported_hunks": list(v.unsupported_hunks),
                }
                for k, v in unsupported_by_path.items()
            },
            sb["unsupported_by_path"],
        )
        self.assertEqual([b.to_plan_dict() for b in batches], sb["batches"])
        self.assertEqual([b.diff_text for b in batches], sb["batch_diff_texts"])

        # Missing fragment in src/mixed.py must never look whole-file verified.
        inv_tuple = tuple(sb["inventory"])
        for batch in batches:
            whole = _decision_whole_diff_paths(inv_tuple, batch, None)
            self.assertEqual(
                list(whole) if whole is not None else None,
                sb["decision_whole_paths_by_batch"][batch.batch_id],
            )
            if "src/mixed.py" in batch.paths:
                self.assertIsNotNone(whole)
                assert whole is not None
                self.assertNotIn("src/mixed.py", whole)

    def test_scenario_c_prepare_context_sizing_and_overflow_shrink_parity(self) -> None:
        sc = self.golden["scenario_c"]
        ctx = self._hydrate_scenario_c_context()

        self.assertEqual([b.to_plan_dict() for b in ctx.planned_batches], sc["batches"])
        self.assertEqual(
            [b.diff_text for b in ctx.planned_batches], sc["batch_diff_texts"]
        )
        self.assertEqual(list(ctx.all_expected_hunk_ids), sc["all_expected_hunk_ids"])
        self.assertEqual(
            {k: list(v) for k, v in ctx.sub_hunks_by_parent.items()},
            sc["sub_hunks_by_parent"],
        )
        self.assertEqual(_to_json_compatible(list(ctx.inventory)), sc["inventory"])
        self.assertEqual(
            _to_json_compatible(list(ctx.non_text_changes)), sc["non_text_changes"]
        )
        self.assertEqual(ctx.inventory_sha256, sc["inventory_sha256"])
        self.assertEqual(ctx.combined_diff_sha256, sc["combined_diff_sha256"])
        self.assertEqual(ctx.policy_digest, sc["policy_digest"])
        self.assertEqual(ctx.configuration_digest, sc["configuration_digest"])
        self.assertEqual(ctx.batch_inventory_max_bytes, sc["batch_inventory_max_bytes"])

        plan_rec = BatchPlanRecord(
            record_id=sc["plan_record"]["record_id"],
            operation_id=sc["plan_record"]["operation_id"],
            base_sha=ctx.base_sha,
            merge_base_sha=ctx.merge_base_sha,
            pr_head_sha=ctx.head_sha,
            inventory_sha256=ctx.inventory_sha256,
            policy_digest=ctx.policy_digest,
            configuration_digest=ctx.configuration_digest,
            max_provider_calls=ctx.max_provider_calls,
            batches=tuple(b.to_plan_dict() for b in ctx.planned_batches),
            non_text_changes=_to_json_compatible(list(ctx.non_text_changes)),
        )
        self.assertEqual(
            canonical_sha256(record_to_dict(plan_rec)), sc["record_plan_sha"]
        )
        self.assertEqual(
            compute_plan_content_sha256(
                base_sha=ctx.base_sha,
                merge_base_sha=ctx.merge_base_sha,
                pr_head_sha=ctx.head_sha,
                inventory_sha256=ctx.inventory_sha256,
                policy_digest=ctx.policy_digest,
                configuration_digest=ctx.configuration_digest,
                batches=tuple(b.to_plan_dict() for b in ctx.planned_batches),
                non_text_changes=ctx.non_text_changes,
            ),
            sc["content_plan_sha"],
        )

        # Tight-ceiling shrink-loop parity
        tight = sc["tight_overflow"]
        ctx_tight = self._hydrate_scenario_c_context(
            batch_prompt_bytes=tight["batch_prompt_bytes"],
            instructions=tight["instructions"],
        )
        self.assertEqual(
            [b.to_plan_dict() for b in ctx_tight.planned_batches], tight["batches"]
        )
        self.assertEqual(
            ctx_tight.batch_inventory_max_bytes, tight["batch_inventory_max_bytes"]
        )
        self.assertEqual(ctx_tight.inventory_sha256, tight["inventory_sha256"])
        self.assertEqual(ctx_tight.combined_diff_sha256, tight["combined_diff_sha256"])

    def test_scenario_d_cold_resume_inline_and_split_pre_refactor_plans(self) -> None:
        sd = self.golden["scenario_d"]

        class _DummyProv:
            name = "openai-compatible"
            model = "gpt-4o-mini"

            def complete(self, _request: Any) -> ProviderResponse:
                raise AssertionError(
                    "provider must not be called during ledger inspection"
                )

        ctx = self._hydrate_scenario_c_context(
            service_override=ReviewService(
                _DummyProv(),
                stages=DEFAULT_STAGES,
                work_budgets=ReviewWorkBudgets(mode="unified"),
            )
        )
        self.assertTrue(ctx.budgeted_discovery)

        # 1. inspect_retained_batch_coverage matches pre-refactor inline, hunk-checkpoint, and split records.
        for case_name in ("inline_whole", "inline_hunk_checkpoints", "split_manifest"):
            case = sd[case_name]
            if case_name == "split_manifest":
                markers = [
                    case["manifest_marker"],
                    *case["part_markers"],
                    case["dispatch0_marker"],
                    case["output0_marker"],
                ]
                planned_batches_arg = ctx.planned_batches
            elif case_name == "inline_hunk_checkpoints":
                markers = [
                    case["plan_marker"],
                    case["dispatch0_marker"],
                    case["output0_marker"],
                    case["dispatch1_marker"],
                    case["attempt1_marker"],
                ]
                planned_batches_arg = tuple(
                    replace(b, hunk_checkpoints=True) for b in ctx.planned_batches
                )
            else:
                markers = [
                    case["plan_marker"],
                    case["dispatch0_marker"],
                    case["output0_marker"],
                ]
                planned_batches_arg = ctx.planned_batches

            with self.subTest(case=case_name):
                comments = _ledger_comments_from_markers(markers)
                summary = inspect_retained_batch_coverage(
                    pr_head_sha=ctx.head_sha,
                    policy_digest=ctx.policy_digest,
                    configuration_digest=ctx.configuration_digest,
                    inventory_sha256=ctx.inventory_sha256,
                    planned_batches=planned_batches_arg,
                    non_text_changes=ctx.non_text_changes,
                    comment_records=comments,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                )
                self.assertTrue(summary.has_retained_coverage)
                self.assertEqual(summary.source_operation_id, case["operation_id"])
                self.assertEqual(
                    list(summary.completed_batch_ids), case["completed_batch_ids"]
                )
                self.assertEqual(
                    list(summary.remaining_batch_ids), case["remaining_batch_ids"]
                )

                # _checkpoint_context keeps exact checkpoint format of the pre-refactor ledger.
                collected = _collected_ledger_from_comments(comments)
                selected_ctx, conflict_id = _checkpoint_context(collected, ctx)
                self.assertIsNone(conflict_id)
                want_hunk = case_name == "inline_hunk_checkpoints"
                self.assertTrue(
                    all(
                        b.hunk_checkpoints is want_hunk
                        for b in selected_ctx.planned_batches
                    )
                )

        # 2. Missing or altered split BatchPlanPartRecord must block fail-closed.
        split_case = sd["split_manifest"]
        (manifest_rec,) = extract_v6_record_markers(split_case["manifest_marker"])
        part_recs = [
            rec
            for pm in split_case["part_markers"]
            for rec in extract_v6_record_markers(pm)
        ]
        with self.assertRaises(ReviewInputError) as missing_ctx:
            reconstruct_split_batch_plan(
                manifest_rec=manifest_rec,
                plan_parts=part_recs[:-1],
            )
        self.assertEqual(
            missing_ctx.exception.diagnostic,
            "incomplete_partitioned_batch_plan_missing_part",
        )

        tampered_payload = {"chunk": part_recs[0].part_payload["chunk"] + " "}
        tampered_part = replace(
            part_recs[0],
            part_payload=tampered_payload,
            part_sha256=canonical_sha256(tampered_payload),
        )
        with self.assertRaises(ReviewInputError) as tampered_ctx:
            reconstruct_split_batch_plan(
                manifest_rec=manifest_rec,
                plan_parts=[tampered_part, *part_recs[1:]],
            )
        self.assertEqual(
            tampered_ctx.exception.diagnostic,
            "corrupted_pr_batch_plan",
        )

        # Missing part also prevents inspect_retained_batch_coverage from adopting the plan.
        missing_summary = inspect_retained_batch_coverage(
            pr_head_sha=ctx.head_sha,
            policy_digest=ctx.policy_digest,
            configuration_digest=ctx.configuration_digest,
            inventory_sha256=ctx.inventory_sha256,
            planned_batches=ctx.planned_batches,
            non_text_changes=ctx.non_text_changes,
            comment_records=_ledger_comments_from_markers(
                [
                    split_case["manifest_marker"],
                    *split_case["part_markers"][:-1],
                    split_case["output0_marker"],
                ]
            ),
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(missing_summary.has_retained_coverage)

    def test_scenario_d_end_to_end_cold_resume_skips_completed_batches_without_repost(
        self,
    ) -> None:
        sc = self.golden["scenario_c"]
        sd = self.golden["scenario_d"]

        for case_name, want_hunk_checkpoints, use_unified in (
            ("inline_whole", False, False),
            ("split_manifest", False, False),
            ("unified_hunk_checkpoints", True, True),
        ):
            case = sd[case_name]
            repo_meta = case if use_unified else sc
            with (
                self.subTest(case=case_name),
                mock.patch(
                    "tests.github.test_v6_one_writer_runner.OWNER", repo_meta["owner"]
                ),
                mock.patch(
                    "tests.github.test_v6_one_writer_runner.REPO", repo_meta["repo"]
                ),
                mock.patch(
                    "tests.github.test_v6_one_writer_runner.REPO_ID",
                    repo_meta["repository_id"],
                ),
                mock.patch(
                    "tests.github.test_v6_one_writer_runner.PR_NUMBER",
                    repo_meta["pull_request"],
                ),
            ):
                pr = _SimulatedPRSurface(
                    head_sha=repo_meta["head_sha"],
                    enable_v6_post_delivery_graphql=True,
                )
                if case_name == "split_manifest":
                    initial_markers = [
                        case["manifest_marker"],
                        *case["part_markers"],
                        case["dispatch0_marker"],
                        case["output0_marker"],
                    ]
                else:
                    initial_markers = [
                        case["plan_marker"],
                        case["dispatch0_marker"],
                        case["output0_marker"],
                    ]
                for marker in initial_markers:
                    pr.add_comment(marker, is_app=True)
                initial_comment_count = len(pr.comments)

                model_calls: list[str] = []

                class _FakeProvider:
                    name = "openai-compatible"
                    model = "gpt-4o-mini"

                    def complete(self, request: Any) -> ProviderResponse:
                        model_calls.append(request.prompt)
                        return ProviderResponse(
                            json.dumps({"summary": "Batch reviewed.", "comments": []}),
                            self.name,
                        )

                service = ReviewService(
                    _FakeProvider(),
                    stages=DEFAULT_STAGES,
                    work_budgets=(
                        ReviewWorkBudgets(mode="unified") if use_unified else None
                    ),
                )
                if use_unified:
                    transport = _GoldenCompareTransport(case)
                    with mock.patch.dict(
                        os.environ, {"OPENAI_API_KEY": "sk-test"}, clear=False
                    ):
                        ctx = prepare_v6_fresh_analysis_context(
                            owner=case["owner"],
                            repo=case["repo"],
                            pull_request=case["pull_request"],
                            head_sha=case["head_sha"],
                            workflow_token_transport=transport,
                            repository_id=case["repository_id"],
                            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                            provider="openai-compatible",
                            model="gpt-4o-mini",
                            allow_custom_endpoint=True,
                            batch_max_files=1,
                        )
                    ctx = replace(ctx, service=service, max_provider_calls=4)
                else:
                    ctx = self._hydrate_scenario_c_context(
                        service_override=service,
                        max_provider_calls=4,
                    )
                completed_b0 = case["completed_batch_ids"][0]
                remaining_batches = [
                    b for b in ctx.planned_batches if b.batch_id != completed_b0
                ]

                sc_owner = repo_meta["owner"]
                sc_repo = repo_meta["repo"]
                sc_repo_id = repo_meta["repository_id"]
                sc_pr = repo_meta["pull_request"]
                op_resume = f"v6:{sc_repo_id}:{sc_pr}:dispatch:resume_{case_name}"
                slot_key = f"v6-pr:github.com:{APP_ID}:9902:{sc_repo_id}:{sc_pr}"
                owner_rec = _make_owner_record(
                    slot_key=slot_key,
                    generation=2,
                    lease_epoch=2,
                    operation_id=op_resume,
                    pr_head_sha=repo_meta["head_sha"],
                )
                pr.run_id = 902
                pr.run_attempt = 1

                def _fence_verifier(proof: WriterOwnershipProof) -> dict[str, Any]:
                    return {
                        "repository_id": proof.repository_id,
                        "pull_request": proof.pull_request,
                        "pr_head_sha": proof.pr_head_sha,
                        "pr_state": "open",
                        "active_writer_epoch": proof.writer_epoch,
                        "active_run_id": proof.run_id,
                        "active_run_attempt": proof.run_attempt,
                        "run_status": "in_progress",
                        "verified_by_broker": True,
                    }

                engine = V6RecoveryEngine(
                    DualCredentialGitHubClient(
                        workflow_token_transport=_ScriptedTransport(pr.handle_wf),
                        broker_app_transport=_ScriptedTransport(pr.handle_app),
                    ),
                    now_fn=lambda: 1_764_380_100.0,
                    sleeper=lambda _s: None,
                    broker_fence_verifier=_fence_verifier,
                    mutation_bound=MutationSanityBound(max_writes=64),
                )
                req = RecoveryRequest(
                    owner=sc_owner,
                    repo=sc_repo,
                    repository_id=sc_repo_id,
                    pull_request=sc_pr,
                    operation_id=op_resume,
                    ownership_proof=WriterOwnershipProof(
                        repository_id=sc_repo_id,
                        pull_request=sc_pr,
                        operation_id=op_resume,
                        run_id=902,
                        run_attempt=1,
                        writer_epoch=2,
                        pr_head_sha=repo_meta["head_sha"],
                        verified_by_broker=True,
                    ),
                    event=GitHubEventKind.WORKFLOW_DISPATCH,
                    visibility=RepositoryVisibility.PUBLIC,
                    granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                    slot_key=slot_key,
                    generation=2,
                    owner_marker=owner_rec,
                    fresh_analysis_context_loader=lambda: ctx,
                    review_remaining=True,
                )
                outcome = engine.recover_and_publish(req)
                self.assertIsInstance(outcome, RecoveryCompleted, outcome)
                assert isinstance(outcome, RecoveryCompleted)
                self.assertEqual(outcome.model_calls_started, len(remaining_batches))
                self.assertEqual(len(model_calls), len(remaining_batches))
                self.assertEqual(len(pr.reviews), 1)
                self.assertEqual(pr.reviews[0]["state"], "COMMENTED")

                # Batch 0 must NOT have been executed again.
                for prompt in model_calls:
                    self.assertNotIn(
                        "ONE = 2" if use_unified else "def alpha(x):", prompt
                    )

                # New BatchOutputRecords were posted ONLY for remaining batches, never re-posting batch 0.
                new_outputs = [
                    rec
                    for comment in pr.comments[initial_comment_count:]
                    for rec in extract_v6_record_markers(comment["body"])
                    if isinstance(rec, BatchOutputRecord)
                ]
                self.assertEqual(
                    [r.batch_id for r in new_outputs],
                    [b.batch_id for b in remaining_batches],
                )
                # Plan saved on the resume operation preserves the expected checkpoint format
                # when budgeted_discovery applies (and legacy mode keeps hunk_checkpoints=False).
                resume_plans = [
                    rec
                    for comment in pr.comments[initial_comment_count:]
                    for rec in extract_v6_record_markers(comment["body"])
                    if isinstance(rec, BatchPlanRecord)
                ]
                if resume_plans and ctx.budgeted_discovery:
                    self.assertTrue(
                        all(
                            (b.get("checkpoint_format") == "hunks-v1")
                            is want_hunk_checkpoints
                            for p in resume_plans
                            for b in p.batches
                        )
                    )


if __name__ == "__main__":
    unittest.main()
