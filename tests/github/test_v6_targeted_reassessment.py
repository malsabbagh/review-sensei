"""Installed v6 CLI tests for exact-head targeted human reassessment."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any
from unittest.mock import Mock, patch

from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_maintainer_commands import load_v6_maintainer_state
from review_sensei_github.v6_reassessment_target import V6ReassessmentTarget
from review_sensei_github.v6_recovery_engine import (
    RecoveryHold,
    RecoveryRequest,
    V6RecoveryEngine,
    _plan_review_and_detail_comments,
)
from review_sensei_github.v6_recovery_ledger import (
    MaintainerStateRecord,
    UnresolvedResultRecord,
    WriterOwnershipProof,
    canonical_sha256,
    extract_v6_record_markers,
    format_v6_record_marker,
)
from review_sensei_github.v6_reply_reassessment import load_v6_reassessment_context
from review_sensei_github.v6_transport import DualCredentialGitHubClient
from review_sensei_github.v6_workflow_event import resolve_workflow_event

from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import ReviewInputError, ReviewSenseiError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ProviderResponse, ReviewComment
from tests.github.test_v6_one_writer_runner import (
    OWNER,
    REPO,
    REPO_ID,
    _ScriptedTransport,
)
from tests.github.test_v6_wave2b_integration import (
    APP_ID,
    BASE_SHA,
    HEAD_A,
    PR_NUMBER,
    _Wave2BHarness,
)

EXPLANATION = "Added an explicit MAX_SIZE check to reject oversized input lengths."
EVIDENCE = "+    if len(data) > MAX_SIZE: raise ValueError('too big')"


def _finding(
    path: str = "src/a.py", detail: str = "Confirm the size limit."
) -> ReviewComment:
    return ReviewComment(
        path,
        2,
        detail,
        blocking=False,
        effective_blocking=False,
        needs_human=True,
    )


class V6TargetedReassessmentTests(_Wave2BHarness):
    def _http_get(
        self,
        method: str,
        path: str,
        *,
        token: str,
        body: dict[str, object] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        self.assertIsNone(body)
        return super()._http_get(method, path, token=token)

    def _request(self, reference: str, *, head: str = HEAD_A) -> None:
        self.source_comment.update(
            id=721,
            body=f"@reviewsensei reassess finding {reference} commit {head}\n{EXPLANATION}",
        )

    def _provider_result(self, instance: str) -> ProviderResponse:
        return ProviderResponse(
            text=json.dumps(
                {
                    "reply_body": "Reviewed the input length.",
                    "assessments": [
                        {
                            "fingerprint": instance,
                            "disposition": "addressed",
                            "rationale": "The added MAX_SIZE comparison checks the input length.",
                            "reply_excerpt": EXPLANATION,
                            "diff_excerpt": EVIDENCE,
                        }
                    ],
                }
            ),
            provider="fixture",
        )

    def _targeted_receipts(self) -> list[Any]:
        return [
            row.findings_payload[0]
            for comment in self.pr.comments
            for row in extract_v6_record_markers(comment["body"], strict=False)
            if isinstance(row, UnresolvedResultRecord)
            and "target" in row.findings_payload[0].get("reassessment", {})
        ]

    def test_eightieth_finding_is_the_only_target_and_does_not_approve(self) -> None:
        earlier_inline = _finding("src/b.py", "Confirm the nonempty input.")
        earlier_files = tuple(
            ReviewComment(
                f"fixtures/part_{i:02d}.txt",
                None,
                f"Confirm the units for part {i}.",
                side="FILE",
                needs_human=True,
            )
            for i in range(78)
        )
        target = _finding()
        instances = self._seed_review_envelope_and_thread(
            comments=(earlier_inline, *earlier_files, target)
        )
        instance = instances[-1]
        self._request("RS-" + instance[:6].upper())
        self.provider.complete.return_value = self._provider_result(instance)
        rc, outcome = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, outcome)
        self.assertEqual(outcome["status"], "completed", outcome)
        self.assertEqual(outcome["model_calls_started"], 1)
        self.assertTrue(outcome["lease_released"])
        self.assertEqual(outcome["check_conclusion"], "action_required")
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertTrue(self.pr.review_threads[1]["isResolved"])
        self.assertFalse(any(r["state"] == "APPROVED" for r in self.pr.reviews))
        self.provider.complete.assert_called_once()
        prompt = self.provider.complete.call_args.args[0].prompt
        self.assertIn(instance, prompt)
        self.assertIn(EVIDENCE, prompt)
        self.assertNotIn("src/b.py", prompt)
        self.assertNotIn("fixtures/part_", prompt)
        self.assertNotIn("reassess finding", prompt)

        (receipt,) = self._targeted_receipts()
        scope = receipt["reassessment"]
        self.assertEqual(
            [row["fingerprint"] for row in scope["assessments"]], [instance]
        )
        self.assertEqual(scope["cleared_fingerprints"], [instance])
        self.assertEqual(scope["remaining_pending_fingerprints"], instances[:-1])
        self.assertFalse(scope["all_pending_cleared"])
        self.assertEqual(scope["target"]["instance"], instance)
        state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertEqual(state.reassessed_fingerprints_for_head(HEAD_A), {instance})

        rc, replay = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, replay)
        self.assertEqual(replay["model_calls_started"], 0)
        self.assertEqual(len(self._targeted_receipts()), 1)
        self.provider.complete.assert_called_once()

    def test_unknown_or_foreign_target_withholds_before_inference(self) -> None:
        finding = _finding()
        self._seed_review_envelope_and_thread(comments=(finding,))
        self._request("b" * 64)
        rc, outcome = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, outcome)
        self.assertEqual(outcome["diagnostic"], "v6_reassessment_target_not_pending")
        self.provider.complete.assert_not_called()
        self.assertEqual(self._targeted_receipts(), [])

    def test_ambiguous_display_prefix_including_an_optional_finding_withholds(
        self,
    ) -> None:
        # The exact two distinct, benign SHA-256 identities share this prefix.
        rows = tuple(
            ReviewComment(
                "fixtures/series.py",
                1,
                f"Check report units for item {i}.",
                needs_human=(i == 2368),
            )
            for i in (2368, 6937)
        )
        ids = self._seed_review_envelope_and_thread(comments=rows)
        self.assertEqual([fp[:6] for fp in ids], ["32cdb1", "32cdb1"])
        self._request("RS-32CDB1")
        rc, outcome = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, outcome)
        self.assertEqual(outcome["diagnostic"], "v6_reassessment_target_ambiguous")
        self.provider.complete.assert_not_called()

    def test_exact_command_rejects_stale_malformed_and_unauthorized_requests(
        self,
    ) -> None:
        instance = finding_instance_fingerprint(_finding())
        for reference, head, permission, diagnostic in (
            (instance, "d" * 40, "write", "v6_reassessment_target_stale"),
            ("RS-12", HEAD_A, "write", "v6_reassessment_target_request_invalid"),
            (instance, HEAD_A, "read", "v6_reassessment_target_unauthorized"),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.actor_permission = permission
                self._request(reference, head=head)
                rc, outcome = self._invoke_cli("issue_comment")
                self.assertNotEqual(rc, 0, outcome)
                self.assertIn(diagnostic, str(outcome))
        self.provider.complete.assert_not_called()
        self.assertEqual(self._targeted_receipts(), [])

    def test_superseding_same_head_review_cannot_activate_the_stale_result(
        self,
    ) -> None:
        finding = _finding()
        (instance,) = self._seed_review_envelope_and_thread(comments=(finding,))
        self._request(instance)
        response = self._provider_result(instance)

        def new_review(*args: Any, **kwargs: Any) -> ProviderResponse:
            self._seed_review_envelope_and_thread(
                comments=(finding, _finding("src/b.py")), suffix="newer"
            )
            return response

        self.provider.complete.side_effect = new_review
        rc, outcome = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, outcome)
        self.assertEqual(
            outcome["diagnostic"], "v6_reassessment_target_result_unverified"
        )
        self.assertEqual(outcome["model_calls_started"], 1)
        self.provider.complete.assert_called_once()
        self.assertFalse(any(t["isResolved"] for t in self.pr.review_threads))
        self.assertFalse(any(r["state"] == "APPROVED" for r in self.pr.reviews))
        self.assertFalse(
            any(
                isinstance(row, MaintainerStateRecord)
                for comment in self.pr.comments
                for row in extract_v6_record_markers(comment["body"], strict=False)
            )
        )

    def test_revoked_source_before_receipt_cannot_save_clearance(self) -> None:
        (instance,) = self._seed_review_envelope_and_thread(comments=(_finding(),))
        self._request(instance)

        def revoke(*args: Any, **kwargs: Any) -> ProviderResponse:
            self.actor_permission = "read"
            return self._provider_result(instance)

        self.provider.complete.side_effect = revoke
        rc, outcome = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, outcome)
        self.assertEqual(outcome["diagnostic"], "feedback_source_unauthorized")
        self.assertEqual(outcome["model_calls_started"], 1)
        self.assertEqual(self._targeted_receipts(), [])
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertFalse(any(r["state"] == "APPROVED" for r in self.pr.reviews))

    def test_delivered_reply_without_source_permission_does_not_clear_finding(
        self,
    ) -> None:
        (instance,) = self._seed_review_envelope_and_thread(comments=(_finding(),))
        self._request(instance)
        self.provider.complete.return_value = self._provider_result(instance)
        original = self.pr.handle_app

        def revoke_after_reply(
            call: dict[str, Any],
        ) -> tuple[int, Mapping[str, str], Any]:
            response = original(call)
            if str((call.get("body") or {}).get("body", "")).startswith("Reassessed `"):
                self.actor_permission = "read"
            return response

        with patch.object(self.pr, "handle_app", side_effect=revoke_after_reply):
            rc, outcome = self._invoke_cli("issue_comment")
        self.assertEqual(rc, 0, outcome)
        self.assertEqual(outcome["model_calls_started"], 1)
        self.assertEqual(outcome["diagnostic"], "v6_reassessment_target_unauthorized")
        self.assertEqual(
            outcome["post_delivery_diagnostics"],
            ["v6_reassessment_target_unauthorized"],
        )
        self.assertIn(
            "v6_reassessment_target_unauthorized",
            (self.tmp / "summary").read_text(encoding="utf-8"),
        )
        self.assertTrue(outcome["lease_released"])
        self.assertIsNone(outcome.get("approval_review_id"))
        self.assertFalse(self.pr.review_threads[0]["isResolved"])
        self.assertEqual(len(self._targeted_receipts()), 1)
        state = load_v6_maintainer_state(
            self.pr.comments, head_sha=HEAD_A, expected_app_id=APP_ID
        )
        self.assertFalse(state.reassessed_fingerprints_for_head(HEAD_A))
        context = load_v6_reassessment_context(
            http=self.http,
            token="fixture",
            repository=self.slug,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            include_published_reviews=False,
        )
        self.assertEqual(
            tuple(f.fingerprint for f in context.pending_findings), (instance,)
        )

    def test_post_delivery_unexpected_error_is_not_swallowed_as_completed(
        self,
    ) -> None:
        (instance,) = self._seed_review_envelope_and_thread(comments=(_finding(),))
        self._request(instance)
        self.provider.complete.return_value = self._provider_result(instance)

        real_resolve = resolve_workflow_event

        def broken_verify_resolve(*args: Any, **kwargs: Any) -> Any:
            op = real_resolve(*args, **kwargs)
            from dataclasses import replace

            def boom(_result: Mapping[str, Any]) -> None:
                raise ReviewSenseiError("unexpected post-delivery verifier fault")

            return replace(op, verify_targeted_result=boom)

        with patch(
            "review_sensei_github.v6_workflow_event.resolve_workflow_event",
            side_effect=broken_verify_resolve,
        ):
            rc, outcome = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, outcome)
        self.assertEqual(outcome["status"], "hold")
        self.assertEqual(outcome["diagnostic"], "v6_runner_failed_closed")
        self.assertFalse(outcome["lease_released"])
        self.assertFalse(
            any(
                isinstance(row, MaintainerStateRecord)
                for comment in self.pr.comments
                for row in extract_v6_record_markers(comment["body"], strict=False)
            )
        )

    def test_post_delivery_missing_targeted_verifier_fails_closed(self) -> None:
        (instance,) = self._seed_review_envelope_and_thread(comments=(_finding(),))
        self._request(instance)
        self.provider.complete.return_value = self._provider_result(instance)

        real_resolve = resolve_workflow_event

        def without_post_verifier(*args: Any, **kwargs: Any) -> Any:
            op = real_resolve(*args, **kwargs)
            from dataclasses import replace

            return replace(op, verify_targeted_result=None)

        with patch(
            "review_sensei_github.v6_workflow_event.resolve_workflow_event",
            side_effect=without_post_verifier,
        ):
            rc, outcome = self._invoke_cli("issue_comment")
        self.assertNotEqual(rc, 0, outcome)
        self.assertEqual(outcome["status"], "hold")
        self.assertEqual(
            outcome["diagnostic"], "v6_reassessment_target_result_unverified"
        )

    def test_recovery_engine_targeted_scope_uses_explicit_flag_and_narrows_hold_errors(
        self,
    ) -> None:
        op_id = f"v6:{REPO_ID}:{PR_NUMBER}:issue_reply:721"
        digest = canonical_sha256(["source"])
        ordinary_item = {
            "schema": "reviewsensei:v6:mention-reply:v1",
            "kind": "issue_reply",
            "source": digest,
            "source_id": 721,
            "root_id": 721,
            "body": "Ordinary reply.",
            "reassessment": {"head_sha": HEAD_A, "cleared_fingerprints": []},
        }
        targeted_item = {
            **ordinary_item,
            "reassessment": {
                "head_sha": HEAD_A,
                "cleared_fingerprints": [],
                "target": {"instance": "a" * 64},
            },
        }

        def make_record(item: dict[str, Any]) -> tuple[UnresolvedResultRecord, str]:
            sha = canonical_sha256((item,))
            return (
                UnresolvedResultRecord(
                    record_id="res-1",
                    operation_id=op_id,
                    pr_head_sha=HEAD_A,
                    payload_sha256=sha,
                    findings_payload=(item,),
                    required_evidence_digests=(digest,),
                ),
                sha,
            )

        def make_request(
            *,
            targeted_reassessment: bool,
            verifier: Any,
        ) -> RecoveryRequest:
            return RecoveryRequest(
                owner=OWNER,
                repo=REPO,
                repository_id=REPO_ID,
                pull_request=PR_NUMBER,
                operation_id=op_id,
                event=GitHubEventKind.ISSUE_COMMENT,
                visibility=RepositoryVisibility.PUBLIC,
                granted_scopes=(),
                ownership_proof=WriterOwnershipProof(
                    repository_id=REPO_ID,
                    pull_request=PR_NUMBER,
                    operation_id=op_id,
                    run_id=1,
                    run_attempt=1,
                    writer_epoch=1,
                    pr_head_sha=HEAD_A,
                    verified_by_broker=True,
                ),
                effect_kind="issue_reply",
                effect_endpoint_id="issue_reply",
                effect_path=f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments",
                observed_evidence_digests=(digest,),
                targeted_reassessment=targeted_reassessment,
                verify_targeted_reassessment=verifier,
            )

        verifier = Mock()
        ordinary_rec, ordinary_sha = make_record(ordinary_item)
        targeted_rec, targeted_sha = make_record(targeted_item)

        # Verifier configured on a non-targeted run does not reject ordinary replies.
        planned = _plan_review_and_detail_comments(
            make_request(targeted_reassessment=False, verifier=verifier),
            pr_result=ordinary_rec,
            payload_sha256=ordinary_sha,
        )
        self.assertEqual(planned.native_lead_body, "Ordinary reply.")
        verifier.assert_not_called()

        # Targeted payload on a non-targeted run is still rejected.
        with self.assertRaises(ReviewInputError) as non_targeted_exc:
            _plan_review_and_detail_comments(
                make_request(targeted_reassessment=False, verifier=verifier),
                pr_result=targeted_rec,
                payload_sha256=targeted_sha,
            )
        self.assertEqual(
            non_targeted_exc.exception.diagnostic,
            "v6_reassessment_target_result_unverified",
        )

        # Targeted run without a verifier fails closed rather than skipping verification.
        with self.assertRaises(ReviewInputError) as missing_verifier_exc:
            _plan_review_and_detail_comments(
                make_request(targeted_reassessment=True, verifier=None),
                pr_result=targeted_rec,
                payload_sha256=targeted_sha,
            )
        self.assertEqual(
            missing_verifier_exc.exception.diagnostic,
            "v6_reassessment_target_result_unverified",
        )

        # recover_and_publish narrows hold conversion to targeted diagnostics only.
        client = DualCredentialGitHubClient(
            workflow_token_transport=_ScriptedTransport(self.pr.handle_wf),
            broker_app_transport=_ScriptedTransport(self.pr.handle_app),
        )
        engine = V6RecoveryEngine(client)

        mismatched_item = {**targeted_item, "source": canonical_sha256(["other"])}
        mismatched_rec, _ = make_record(mismatched_item)
        self.pr.comments.append(
            {
                "id": 9901,
                "user": {"id": 9001, "login": "reviewsensei[bot]", "type": "Bot"},
                "performed_via_github_app": {"id": APP_ID},
                "body": format_v6_record_marker(mismatched_rec),
            }
        )
        req_mismatch = make_request(targeted_reassessment=True, verifier=verifier)
        from dataclasses import replace as dc_replace

        req_mismatch = dc_replace(
            req_mismatch,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            has_active_write_lease=False,
        )
        with self.assertRaises(ReviewInputError) as binding_exc:
            engine.recover_and_publish(req_mismatch)
        self.assertEqual(binding_exc.exception.diagnostic, "v6_mention_binding_invalid")

        self.pr.comments.pop()
        self.pr.comments.append(
            {
                "id": 9902,
                "user": {"id": 9001, "login": "reviewsensei[bot]", "type": "Bot"},
                "performed_via_github_app": {"id": APP_ID},
                "body": format_v6_record_marker(targeted_rec),
            }
        )

        def fail_target(_item: Mapping[str, Any]) -> None:
            raise ReviewInputError(
                "target retired", diagnostic="v6_reassessment_target_not_pending"
            )

        req_target_hold = dc_replace(
            make_request(targeted_reassessment=True, verifier=fail_target),
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            has_active_write_lease=False,
        )
        hold_outcome = engine.recover_and_publish(req_target_hold)
        self.assertIsInstance(hold_outcome, RecoveryHold)
        assert isinstance(hold_outcome, RecoveryHold)
        self.assertEqual(hold_outcome.blocker, "v6_reassessment_target_not_pending")

    def test_reassessment_target_match_distinguishes_instance_lifecycle_alias_and_ambiguity(
        self,
    ) -> None:
        finding = _finding()
        (instance,) = self._seed_review_envelope_and_thread(comments=(finding,))
        lifecycle_alias = finding_lifecycle_for_comment(finding).fingerprint
        self.assertNotEqual(instance, lifecycle_alias)
        record = next(
            row
            for comment in self.pr.comments
            for row in extract_v6_record_markers(comment["body"], strict=False)
            if isinstance(row, UnresolvedResultRecord)
        )

        # Full 64-char instance succeeds when pending.
        self.assertEqual(
            V6ReassessmentTarget(instance, HEAD_A).match(
                record, base_sha=BASE_SHA, pending=(instance,)
            ),
            instance,
        )

        # Full 64-char instance refuses when already cleared (not pending).
        with self.assertRaises(ReviewInputError) as cleared_exc:
            V6ReassessmentTarget(instance, HEAD_A).match(
                record, base_sha=BASE_SHA, pending=()
            )
        self.assertEqual(
            cleared_exc.exception.diagnostic, "v6_reassessment_target_not_pending"
        )

        # Full 64-char lifecycle alias refuses both when pending and when cleared.
        for pending in ((instance,), ()):
            with self.assertRaises(ReviewInputError) as alias_exc:
                V6ReassessmentTarget(lifecycle_alias, HEAD_A).match(
                    record, base_sha=BASE_SHA, pending=pending
                )
            self.assertEqual(
                alias_exc.exception.diagnostic, "v6_reassessment_target_not_pending"
            )

        # Ambiguous short prefix across two pending findings refuses as ambiguous.
        rows = tuple(
            ReviewComment(
                "fixtures/series.py",
                1,
                f"Check report units for item {i}.",
                needs_human=True,
            )
            for i in (2368, 6937)
        )
        self._seed_review_envelope_and_thread(comments=rows, suffix="ambiguous")
        ambiguous_record = [
            row
            for comment in self.pr.comments
            for row in extract_v6_record_markers(comment["body"], strict=False)
            if isinstance(row, UnresolvedResultRecord)
        ][-1]
        ambiguous_ids = tuple(finding_instance_fingerprint(comment) for comment in rows)
        with self.assertRaises(ReviewInputError) as ambiguous_exc:
            V6ReassessmentTarget("rs-32cdb1", HEAD_A).match(
                ambiguous_record, base_sha=BASE_SHA, pending=ambiguous_ids
            )
        self.assertEqual(
            ambiguous_exc.exception.diagnostic, "v6_reassessment_target_ambiguous"
        )
