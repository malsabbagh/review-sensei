"""Unit tests for ReviewSensei v6 maintainer commands and ledger state."""

from __future__ import annotations

import hashlib
import unittest
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from review_sensei_github.v6_credential_matrix import (
    WORKFLOW_READ_ONLY_SCOPES,
    GitHubEventKind,
    RepositoryVisibility,
)
from review_sensei_github.v6_maintainer_commands import (
    V6MaintainerDisposition,
    _apply_maintainer_state_record,
    _build_next_state_record,
    _extract_verified_records,
    _fold_maintainer_state,
    execute_v6_maintainer_command,
    format_maintainer_state_comment,
    latest_v6_batch_plan,
    load_v6_maintainer_state,
)
from review_sensei_github.v6_recovery_engine import (
    _partition_storage_id,
    _split_batch_plan_into_parts,
)
from review_sensei_github.v6_recovery_ledger import (
    MAINTAINER_STATE_SCHEMA,
    MAX_MARKER_ENCODED_BYTES,
    VALID_V6_RECORD_SCHEMAS,
    AdvisoryProgressHint,
    BatchAttemptRecord,
    BatchDispatchRecord,
    BatchOutputRecord,
    BatchPlanRecord,
    CompletionReceiptRecord,
    MaintainerStateRecord,
    ResultManifestRecord,
    ResultPartRecord,
    UnresolvedResultRecord,
    V6LedgerIntegrityError,
    WriteIntentRecord,
    canonical_sha256,
    format_v6_record_marker,
    parse_v6_record_marker,
    reconcile_immutable_records,
    record_to_dict,
)
from review_sensei_github.v6_transport import DualCredentialGitHubClient

from review_sensei.bounded_evidence import evidence_manifest, partition_evidence
from review_sensei.context import finding_lifecycle_for_comment
from review_sensei.errors import ReviewInputError
from review_sensei.human_assessment import finding_instance_fingerprint
from review_sensei.models import ReviewComment, ReviewResult
from review_sensei.presentation import assign_finding_identifiers

OWNER = "octo"
REPO = "repo"
PR_NUMBER = 42
APP_ID = 424242
BOT_LOGIN = "reviewsensei[bot]"
BOT_USER_ID = 9001
HEAD_A = "a" * 40
HEAD_B = "b" * 40
BASE_SHA = "0" * 40
INV_SHA_1 = "1" * 64


def _app_comment(
    body: str, *, comment_id: int = 100, app_id: int = APP_ID
) -> dict[str, Any]:
    return {
        "id": comment_id,
        "body": body,
        "performed_via_github_app": {"id": app_id, "slug": "reviewsensei"},
        "user": {"id": BOT_USER_ID, "login": BOT_LOGIN, "type": "Bot"},
    }


def _human_comment(
    body: str, *, comment_id: int = 200, login: str = "mallory"
) -> dict[str, Any]:
    return {
        "id": comment_id,
        "body": body,
        "user": {"id": 55, "login": login, "type": "User"},
    }


def _finding_fp(path: str, line: int, body: str, *, blocking: bool = True) -> str:
    comment = ReviewComment(
        path=path,
        line=line,
        body=body,
        blocking=blocking,
        effective_blocking=blocking,
        side="RIGHT",
    )
    return finding_lifecycle_for_comment(comment).fingerprint


def _unresolved_record(
    *,
    head_sha: str = HEAD_A,
    op_id: str = "op-1",
    review_status: str = "complete",
    findings: list[dict[str, Any]] | None = None,
) -> UnresolvedResultRecord:
    payload = [
        {
            "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
            "review_body": "Summary",
            "event": "COMMENT",
            "comments": [],
            "findings": findings or [],
            "provider": "openai-compatible",
            "model": "gpt-4o-mini",
            "review_status": review_status,
            "content_digest": "d" * 64,
        }
    ]
    return UnresolvedResultRecord(
        record_id=f"unresolved:{op_id}",
        operation_id=op_id,
        pr_head_sha=head_sha,
        payload_sha256=canonical_sha256(payload),
        findings_payload=tuple(payload),
        required_evidence_digests=(),
    )


def _one_batch_plan(op_id: str) -> BatchPlanRecord:
    return BatchPlanRecord(
        record_id=f"plan:{op_id}",
        operation_id=op_id,
        base_sha=BASE_SHA,
        merge_base_sha=BASE_SHA,
        pr_head_sha=HEAD_A,
        inventory_sha256=INV_SHA_1,
        policy_digest="a" * 64,
        configuration_digest="b" * 64,
        max_provider_calls=1,
        batches=({"batch_id": "batch-1", "primary_hunk_ids": ["h1"]},),
    )


class _RecordingTransport:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> tuple[int, Mapping[str, str], Any]:
        call = {"method": method, "path": path, "body": body}
        self.calls.append(call)
        return self._handler(call)


class V6MaintainerLedgerRecordTests(unittest.TestCase):
    def test_command_after_near_limit_snapshot_persists_only_its_delta(self) -> None:
        old_dispositions = tuple(
            {
                "fingerprint": f"{index:064x}",
                "action": "accept-risk",
                "reason": "reviewed " + "x" * 450,
                "actor": "alice",
                "head_sha": HEAD_A,
                "recorded_at": "2026-12-25T00:00:00Z",
            }
            for index in range(95)
        )
        legacy_snapshot = MaintainerStateRecord(
            record_id="old",
            operation_id="old",
            pr_head_sha=HEAD_A,
            dispositions=old_dispositions,
            actor="alice",
            updated_at="2026-12-25T00:00:00Z",
        )
        old_body = format_maintainer_state_comment(legacy_snapshot)
        self.assertGreater(len(old_body.encode()), MAX_MARKER_ENCODED_BYTES - 256)

        old_entries = _extract_verified_records(
            [_app_comment(old_body, comment_id=1)],
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        previous = _fold_maintainer_state(old_entries, head_sha=HEAD_A)
        next_disposition = V6MaintainerDisposition(
            fingerprint=f"{95:064x}",
            action="accept-risk",
            reason="individually reviewed new finding",
            actor="alice",
            head_sha=HEAD_A,
            recorded_at="2026-12-25T00:01:00Z",
        )
        with self.assertRaises(V6LedgerIntegrityError) as oversized:
            format_v6_record_marker(
                replace(
                    legacy_snapshot,
                    dispositions=(*old_dispositions, next_disposition.to_dict()),
                )
            )
        self.assertEqual(oversized.exception.diagnostic, "v6_marker_too_large")
        delta = _build_next_state_record(
            previous_state=previous,
            operation_id="new",
            head_sha=HEAD_A,
            paused=True,
            extra_dispositions=(next_disposition,),
            extra_coverage_token=HEAD_A,
            extra_media_token=f"{HEAD_A}:{INV_SHA_1}",
            extra_reassessed_fingerprints=("f" * 64,),
            actor="alice",
            updated_at="2026-12-25T00:01:00Z",
        )
        updated = _apply_maintainer_state_record(previous, delta)
        self.assertEqual(len(delta.dispositions), 1)
        self.assertEqual(len(updated.dispositions), 96)
        new_body = format_maintainer_state_comment(delta)
        self.assertLess(len(new_body.encode()), MAX_MARKER_ENCODED_BYTES)

        new_entries = _extract_verified_records(
            [_app_comment(new_body, comment_id=2)],
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        cold = _fold_maintainer_state([*old_entries, *new_entries], head_sha=HEAD_A)
        self.assertEqual(updated, cold)
        self.assertTrue(cold.paused)
        self.assertEqual(len(cold.dispositions), 96)
        self.assertEqual(cold.dispositions[0].reason, "reviewed " + "x" * 450)
        self.assertEqual(cold.dispositions[-1], next_disposition)
        self.assertEqual(cold.accepted_coverage, (HEAD_A,))
        self.assertEqual(cold.accepted_media, (f"{HEAD_A}:{INV_SHA_1}",))
        self.assertEqual(cold.reassessed_fingerprints_for_head(HEAD_A), {"f" * 64})
        # An absent historical comment cannot be replaced by an empty delta.
        self.assertEqual(
            len(_fold_maintainer_state(new_entries, head_sha=HEAD_A).dispositions),
            1,
        )
        with self.assertRaises(ReviewInputError):
            _apply_maintainer_state_record(replace(previous, head_sha=HEAD_B), delta)
        with self.assertRaises(ReviewInputError):
            _build_next_state_record(
                previous_state=replace(previous, head_sha=HEAD_B),
                operation_id="wrong-head",
                head_sha=HEAD_A,
                paused=False,
                actor="alice",
                updated_at="2026-12-25T00:02:00Z",
            )

    def test_maintainer_state_record_roundtrip_and_reconciliation(self) -> None:
        self.assertIn(MAINTAINER_STATE_SCHEMA, VALID_V6_RECORD_SCHEMAS)
        rec = MaintainerStateRecord(
            record_id="maintainer-state:op-1:abc",
            operation_id="op-1",
            pr_head_sha=HEAD_A,
            paused=True,
            dispositions=(
                {
                    "fingerprint": "c" * 64,
                    "action": "accept-risk",
                    "reason": "acceptable risk",
                    "actor": "alice",
                    "head_sha": HEAD_A,
                    "recorded_at": "2026-11-29T00:00:00Z",
                },
            ),
            accepted_coverage_heads=(HEAD_A,),
            accepted_media_heads=(f"{HEAD_A}:{INV_SHA_1}",),
            reassessed_human_fingerprints=("d" * 64,),
            actor="alice",
            updated_at="2026-11-29T00:00:00Z",
        )
        marker = format_maintainer_state_comment(rec, summary="State updated.")
        parsed = parse_v6_record_marker(marker.splitlines()[-1])
        self.assertEqual(parsed, rec)
        self.assertEqual(record_to_dict(rec)["schema"], MAINTAINER_STATE_SCHEMA)

        # Rejects secrets embedded in dispositions or actor.
        with self.assertRaises(V6LedgerIntegrityError):
            MaintainerStateRecord(
                record_id="ms-secret",
                operation_id="op-s",
                pr_head_sha=HEAD_A,
                paused=False,
                dispositions=(
                    {
                        "fingerprint": "c" * 64,
                        "action": "accept-risk",
                        "reason": "ghs_secret_token_value",
                        "actor": "alice",
                        "head_sha": HEAD_A,
                        "recorded_at": "2026-11-29T00:00:00Z",
                    },
                ),
                actor="alice",
                updated_at="2026-11-29T00:00:00Z",
            )

        # Rejects unknown inner disposition keys and invalid head/fingerprint tokens.
        with self.assertRaises(ReviewInputError):
            MaintainerStateRecord(
                record_id="ms-bad-key",
                operation_id="op-bad",
                pr_head_sha=HEAD_A,
                paused=False,
                dispositions=(
                    {
                        "fingerprint": "c" * 64,
                        "action": "accept-risk",
                        "reason": "ok",
                        "actor": "alice",
                        "head_sha": HEAD_A,
                        "recorded_at": "2026-11-29T00:00:00Z",
                        "unexpected": "nope",
                    },
                ),
                actor="alice",
                updated_at="2026-11-29T00:00:00Z",
            )
        with self.assertRaises(ReviewInputError):
            MaintainerStateRecord(
                record_id="ms-bad-cov",
                operation_id="op-bad-cov",
                pr_head_sha=HEAD_A,
                accepted_coverage_heads=("not-a-sha",),
                actor="alice",
                updated_at="2026-11-29T00:00:00Z",
            )

        # Deduplicates accepted_coverage_heads / accepted_media_heads / reassessed_human_fingerprints.
        dedup_rec = MaintainerStateRecord(
            record_id="ms-dedup",
            operation_id="op-dedup",
            pr_head_sha=HEAD_A,
            accepted_coverage_heads=(HEAD_A, HEAD_A),
            accepted_media_heads=(f"{HEAD_A}:{INV_SHA_1}", f"{HEAD_A}:{INV_SHA_1}"),
            reassessed_human_fingerprints=("d" * 64, "d" * 64),
            actor="alice",
            updated_at="2026-11-29T00:00:00Z",
        )
        self.assertEqual(dedup_rec.accepted_coverage_heads, (HEAD_A,))
        self.assertEqual(dedup_rec.accepted_media_heads, (f"{HEAD_A}:{INV_SHA_1}",))
        self.assertEqual(dedup_rec.reassessed_human_fingerprints, ("d" * 64,))

        # reconcile_immutable_records cleanly skips MaintainerStateRecord and counts ignored_records.
        intent = WriteIntentRecord(
            record_id="intent:1",
            operation_id="op-1",
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256="e" * 64,
            target_digest="t1",
        )
        receipt = CompletionReceiptRecord(
            record_id="receipt:1",
            operation_id="op-1",
            writer_epoch=1,
            github_effect_id=101,
            payload_sha256="e" * 64,
            completed_at="2026-11-29T00:00:01Z",
        )
        summary = reconcile_immutable_records([intent, rec], [receipt, rec])
        self.assertEqual(summary.completed_operations, ("op-1",))
        self.assertEqual(summary.unreconciled_intents, ())
        self.assertEqual(summary.conflicting_records, ())
        self.assertEqual(summary.ignored_records, 2)

    def test_load_v6_maintainer_state_ignores_spoofed_comments_and_folds_heads(
        self,
    ) -> None:
        fp_a = "1" * 64
        fp_b = "2" * 64
        rec_head_a = MaintainerStateRecord(
            record_id="ms-1",
            operation_id="op-cmd-1",
            pr_head_sha=HEAD_A,
            paused=True,
            dispositions=(
                {
                    "fingerprint": fp_a,
                    "action": "dismiss",
                    "reason": "false positive",
                    "actor": "alice",
                    "head_sha": HEAD_A,
                    "recorded_at": "2026-11-29T00:01:00Z",
                },
            ),
            accepted_coverage_heads=(HEAD_A,),
            accepted_media_heads=(HEAD_A,),
            reassessed_human_fingerprints=("3" * 64,),
            actor="alice",
            updated_at="2026-11-29T00:01:00Z",
        )
        spoofed_human = MaintainerStateRecord(
            record_id="ms-spoof",
            operation_id="op-spoof",
            pr_head_sha=HEAD_B,
            paused=False,
            dispositions=(
                {
                    "fingerprint": fp_b,
                    "action": "accept-risk",
                    "reason": "spoofed override",
                    "actor": "mallory",
                    "head_sha": HEAD_B,
                    "recorded_at": "2026-11-29T00:02:00Z",
                },
            ),
            accepted_coverage_heads=(HEAD_B,),
            accepted_media_heads=(HEAD_B,),
            reassessed_human_fingerprints=("4" * 64,),
            actor="mallory",
            updated_at="2026-11-29T00:02:00Z",
        )
        spoofed_other_app = MaintainerStateRecord(
            record_id="ms-evil-app",
            operation_id="op-evil",
            pr_head_sha=HEAD_B,
            paused=False,
            accepted_coverage_heads=(HEAD_B,),
            actor="evil",
            updated_at="2026-11-29T00:03:00Z",
        )

        comments = [
            _app_comment(format_maintainer_state_comment(rec_head_a), comment_id=1),
            _human_comment(
                format_maintainer_state_comment(spoofed_human), comment_id=2
            ),
            _app_comment(
                format_maintainer_state_comment(spoofed_other_app),
                comment_id=3,
                app_id=999999,
            ),
        ]

        state_a = load_v6_maintainer_state(
            comments,
            head_sha=HEAD_A,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(state_a.paused)
        self.assertEqual(
            state_a.disposed_fingerprints_for_head(HEAD_A), frozenset({fp_a})
        )
        self.assertTrue(state_a.is_coverage_accepted(HEAD_A))
        self.assertTrue(state_a.is_media_accepted(HEAD_A))
        self.assertEqual(
            state_a.reassessed_fingerprints_for_head(HEAD_A), frozenset({"3" * 64})
        )

        # Loading for HEAD_B must NOT inherit HEAD_A dispositions/coverage/media/reassessment,
        # and spoofed HEAD_B markers must be completely ignored.
        state_b = load_v6_maintainer_state(
            comments,
            head_sha=HEAD_B,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(
            state_b.paused
        )  # PR-wide operator pause remains paused until continue
        self.assertEqual(state_b.disposed_fingerprints_for_head(HEAD_B), frozenset())
        self.assertFalse(state_b.is_coverage_accepted(HEAD_B))
        self.assertFalse(state_b.is_media_accepted(HEAD_B))
        self.assertEqual(state_b.reassessed_fingerprints_for_head(HEAD_B), frozenset())

    def test_unscoped_load_keeps_each_heads_own_instance_history(self) -> None:
        comments = []
        expected = {}
        for head, body in ((HEAD_A, "Show the units."), (HEAD_B, "Show the total.")):
            finding = ReviewComment("report.txt", 2, body, blocking=True)
            expected[head] = {finding_instance_fingerprint(finding)}
            saved = _unresolved_record(
                head_sha=head, op_id=head, findings=[finding.to_dict()]
            )
            state = MaintainerStateRecord(
                record_id=f"state-{head}",
                operation_id=f"command-{head}",
                pr_head_sha=head,
                paused=False,
                actor="owner",
                updated_at="2026-01-01T00:00:00Z",
                reassessed_human_fingerprints=(
                    finding_lifecycle_for_comment(finding).fingerprint,
                ),
            )
            for record in (saved, state):
                comments.append(
                    _app_comment(
                        format_v6_record_marker(record), comment_id=len(comments) + 1
                    )
                )
        (target,) = expected[HEAD_B]
        decided = execute_v6_maintainer_command(
            body=f"@reviewsensei dismiss {target} --reason Reviewed",
            actor="owner",
            actor_association="OWNER",
            head_sha=HEAD_B,
            comments=comments,
            expected_app_id=APP_ID,
        )
        self.assertEqual(decided.resolved_fingerprints, (target,))
        self.assertIsNotNone(decided.state_record)
        comments.append(
            _app_comment(format_v6_record_marker(decided.state_record), comment_id=5)
        )
        restored = load_v6_maintainer_state(comments, expected_app_id=APP_ID)
        self.assertEqual(restored.disposed_fingerprints_for_head(HEAD_B), {target})
        self.assertFalse(restored.disposed_fingerprints_for_head(HEAD_A))
        (original,) = expected[HEAD_A]
        on_original = execute_v6_maintainer_command(
            body=f"@reviewsensei dismiss {original} --reason Reviewed",
            actor="owner",
            actor_association="OWNER",
            head_sha=HEAD_A,
            comments=comments,
            expected_app_id=APP_ID,
        )
        self.assertEqual(on_original.resolved_fingerprints, (original,))
        self.assertEqual(
            {
                head: {t.instance for t in targets}
                for head, targets in restored.finding_targets_by_head.items()
            },
            expected,
        )

    def test_load_v6_maintainer_state_paginates_via_workflow_token(self) -> None:
        rec = MaintainerStateRecord(
            record_id="ms-page",
            operation_id="op-page",
            pr_head_sha=HEAD_A,
            paused=True,
            actor="alice",
            updated_at="2026-11-29T00:05:00Z",
        )
        pages = {
            f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments?per_page=100&sort=created&direction=asc": (
                200,
                {
                    "Link": f'<https://api.github.com/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments?page=2>; rel="next"'
                },
                [_human_comment("hello", comment_id=10)],
            ),
            f"/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments?page=2&sort=created&direction=asc": (
                200,
                {},
                [_app_comment(format_maintainer_state_comment(rec), comment_id=11)],
            ),
        }
        wf_tr = _RecordingTransport(lambda call: pages[call["path"]])
        app_tr = _RecordingTransport(
            lambda call: (_ for _ in ()).throw(AssertionError("App transport unused"))
        )
        client = DualCredentialGitHubClient(
            workflow_token_transport=wf_tr,
            broker_app_transport=app_tr,
        )
        state = load_v6_maintainer_state(
            dual_client=client,
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            head_sha=HEAD_A,
            event=GitHubEventKind.ISSUE_COMMENT,
            visibility=RepositoryVisibility.PUBLIC,
            granted_scopes=WORKFLOW_READ_ONLY_SCOPES,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(state.paused)
        self.assertEqual(len(wf_tr.calls), 2)
        self.assertEqual(app_tr.calls, [])

        # Both a repeated URL and advancing URLs with no records must stop.
        loop_tr = _RecordingTransport(
            lambda call: (
                200,
                {
                    "Link": f'<https://api.github.com/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments?per_page=100>; rel="next"'
                },
                [],
            )
        )
        loop_client = DualCredentialGitHubClient(
            workflow_token_transport=loop_tr,
            broker_app_transport=app_tr,
        )
        with self.assertRaises(ReviewInputError) as loop_ctx:
            load_v6_maintainer_state(
                dual_client=loop_client,
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
            )
        self.assertEqual(loop_ctx.exception.diagnostic, "v6_recovery_stalled")
        self.assertEqual(len(loop_tr.calls), 1)

        page_counter = {"n": 0}

        def _always_next(_call: dict[str, Any]) -> tuple[int, Mapping[str, str], Any]:
            page_counter["n"] += 1
            return (
                200,
                {
                    "Link": f'<https://api.github.com/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}/comments?page={page_counter["n"] + 1}>; rel="next"'
                },
                [],
            )

        trunc_client = DualCredentialGitHubClient(
            workflow_token_transport=_RecordingTransport(_always_next),
            broker_app_transport=app_tr,
        )
        with self.assertRaises(ReviewInputError) as trunc_ctx:
            load_v6_maintainer_state(
                dual_client=trunc_client,
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                head_sha=HEAD_A,
            )
        self.assertEqual(trunc_ctx.exception.diagnostic, "v6_recovery_stalled")
        self.assertEqual(page_counter["n"], 2)

    def test_load_v6_maintainer_state_skips_corrupt_historical_app_marker(self) -> None:
        valid_rec = MaintainerStateRecord(
            record_id="ms-valid",
            operation_id="op-valid",
            pr_head_sha=HEAD_A,
            paused=True,
            actor="alice",
            updated_at="2026-11-29T00:05:00Z",
        )
        corrupt_marker = (
            "<!-- reviewsensei:v6:record sha256="
            + ("0" * 64)
            + ' payload={"schema":"reviewsensei:v6:maintainer-state:v1","record_id":"bad"} -->'
        )
        comments = [
            _app_comment(
                corrupt_marker + "\n" + format_maintainer_state_comment(valid_rec),
                comment_id=1,
            ),
            _app_comment(corrupt_marker, comment_id=2),
        ]
        state = load_v6_maintainer_state(
            comments,
            head_sha=HEAD_A,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(state.paused)


class V6MaintainerCommandExecutionTests(unittest.TestCase):
    def test_status_and_missing_target_report_a_same_head_manifest_digest_mismatch(
        self,
    ) -> None:
        row = {
            "path": "report.txt",
            "line": 2,
            "body": "Fixture prose",
            "blocking": True,
        }
        payload = {"items": [row]}
        digest = canonical_sha256([row])
        part = ResultPartRecord(
            record_id="saved-part",
            operation_id="saved",
            pr_head_sha=HEAD_A,
            payload_sha256=digest,
            part_index=0,
            part_count=1,
            part_sha256=canonical_sha256(payload),
            part_payload=payload,
        )
        manifest = ResultManifestRecord(
            record_id="saved-manifest",
            operation_id="saved",
            pr_head_sha=HEAD_A,
            payload_sha256=digest,
            part_record_ids=(part.record_id,),
            part_comment_ids=(1,),
            manifest={},
        )
        changed_payload = {"items": [{**row, "body": "Unverified fixture prose"}]}
        changed_part = replace(
            part,
            part_payload=changed_payload,
            part_sha256=canonical_sha256(changed_payload),
        )
        part_comment = _app_comment(format_v6_record_marker(changed_part), comment_id=1)
        manifest_comment = _app_comment(format_v6_record_marker(manifest), comment_id=2)
        current = _app_comment(
            format_v6_record_marker(
                _unresolved_record(
                    findings=[
                        {
                            "path": "units.txt",
                            "line": 1,
                            "body": "Include units.",
                            "blocking": True,
                        }
                    ]
                )
            ),
            comment_id=3,
        )

        def run(body: str, comments: list[dict[str, Any]], head: str = HEAD_A):
            return execute_v6_maintainer_command(
                body=body,
                actor="maintainer",
                actor_association="OWNER",
                head_sha=head,
                comments=comments,
                expected_app_id=APP_ID,
            )

        status = "@reviewsensei review status"
        warning = "Excluded 1 saved result manifest on this head because the saved parts could not be verified."
        corrupt = [part_comment, manifest_comment, current]
        reply = run(status, corrupt).reply_body
        self.assertIn(warning, reply)
        self.assertIn("Open blocking findings**: 1", reply)
        self.assertIn("Include units.", reply)
        excluded = finding_instance_fingerprint(
            ReviewComment("report.txt", 2, "Unverified fixture prose")
        )
        command = f"@reviewsensei dismiss {excluded} --reason Reviewed"
        missing = run(command, corrupt)
        self.assertEqual(missing.diagnostic, "v6_disposition_target_not_found")
        self.assertFalse(missing.applied)
        self.assertIsNone(missing.state_record)
        self.assertFalse(missing.updated_state.dispositions)
        self.assertIn(warning, missing.reply_body)
        for value in (digest, "report.txt", "Unverified fixture prose"):
            self.assertNotIn(value, reply)
            self.assertNotIn(value, missing.reply_body)

        valid = [
            _app_comment(format_v6_record_marker(part), comment_id=1),
            manifest_comment,
        ]
        self.assertIn("Fixture prose", run(status, valid).reply_body)
        for comments, head in (
            (valid, HEAD_A),
            ([], HEAD_A),
            (corrupt, HEAD_B),
            ([part_comment, _human_comment(manifest_comment["body"])], HEAD_A),
        ):
            self.assertNotIn(
                "saved result manifest", run(status, comments, head).reply_body
            )
            self.assertNotIn(
                "saved result manifest", run(command, comments, head).reply_body
            )

    def test_operator_sees_excluded_older_batch_plans_and_newest_damage_still_holds(
        self,
    ) -> None:
        old = _one_batch_plan("earlier")
        latest = _one_batch_plan("current")
        _, parts, manifest = _split_batch_plan_into_parts(old, input_digest="fixture")
        row = ReviewComment("units.txt", 2, "Include the units.", blocking=True)
        saved = _unresolved_record(op_id=latest.operation_id, findings=[row.to_dict()])
        other = _one_batch_plan("unrelated")
        _, _, foreign = _split_batch_plan_into_parts(
            replace(other, pr_head_sha=HEAD_B), input_digest="fixture"
        )
        ordinary = [
            _app_comment(format_v6_record_marker(r), comment_id=i)
            for i, r in enumerate((foreign, latest, saved), 3)
        ]
        warning = "Excluded 1 saved batch plan manifest on this head because the saved parts could not be verified."

        def run(body, earlier):
            return execute_v6_maintainer_command(
                body=body,
                actor="owner",
                actor_association="OWNER",
                head_sha=HEAD_A,
                expected_app_id=APP_ID,
                comments=[*earlier, *ordinary],
            )

        status = "@reviewsensei review status"
        broken = [_app_comment(format_v6_record_marker(manifest), comment_id=2)]
        reply = run(status, broken).reply_body
        self.assertEqual(reply.count(warning), 1)
        self.assertIn("Open blocking findings**: 1", reply)
        missing = run(
            "@reviewsensei dismiss " + "e" * 64 + " --reason Reviewed", broken
        )
        self.assertEqual(missing.diagnostic, "v6_disposition_target_not_found")
        self.assertIn(warning, missing.reply_body)
        self.assertIsNone(missing.state_record)
        for detail in (
            old.operation_id,
            manifest.record_id,
            manifest.part_record_ids[0],
        ):
            self.assertNotIn(detail, reply)
        restored = [
            _app_comment(format_v6_record_marker(p), comment_id=i)
            for i, p in enumerate(parts, 1)
        ]
        self.assertNotIn("Excluded", run(status, [*restored, *broken]).reply_body)
        self.assertNotIn(
            "Excluded", run(status, [_human_comment(broken[0]["body"])]).reply_body
        )
        self.assertEqual(latest_v6_batch_plan([manifest, latest], HEAD_A), latest)
        with self.assertRaises(ReviewInputError) as caught:
            latest_v6_batch_plan([latest, manifest], HEAD_A)
        self.assertEqual(
            caught.exception.diagnostic,
            "incomplete_partitioned_batch_plan_missing_part",
        )

    def test_continue_follows_the_latest_final_status_and_legacy_batch_attempt(
        self,
    ) -> None:
        plan = _one_batch_plan("current")
        complete = BatchOutputRecord(
            record_id="first",
            operation_id=plan.operation_id,
            batch_id="batch-1",
            plan_sha256=canonical_sha256(record_to_dict(plan)),
            hunk_ids_reviewed=("h1",),
            findings=(),
            summary="Finished batch",
            provider="fixture",
        )
        retry = replace(complete, record_id="retry", attempt=2, review_status="partial")
        final = _unresolved_record(op_id=plan.operation_id)
        row = ReviewComment("units.txt", 2, "Include the units.").to_dict()
        legacy = replace(
            final, findings_payload=(row,), payload_sha256=canonical_sha256([row])
        )
        for result, outputs, should_continue, done in (
            (final, (retry,), False, 0),
            (
                _unresolved_record(op_id=plan.operation_id, review_status="partial"),
                (complete,),
                True,
                1,
            ),
            (
                _unresolved_record(op_id=plan.operation_id, review_status="incomplete"),
                (complete,),
                True,
                1,
            ),
            (legacy, (complete,), False, 1),
            (legacy, (complete, retry), True, 0),
            (legacy, (retry, complete), True, 0),
        ):
            with self.subTest(
                payload=result.payload_sha256, outputs=[o.attempt for o in outputs]
            ):
                records = (plan, *outputs, result)

                def run(body: str):
                    return execute_v6_maintainer_command(
                        body=body,
                        actor="owner",
                        actor_association="OWNER",
                        head_sha=HEAD_A,
                        expected_app_id=APP_ID,
                        comments=[
                            _app_comment(format_v6_record_marker(r), comment_id=i)
                            for i, r in enumerate(records, 1)
                        ],
                    )

                self.assertEqual(
                    run("@reviewsensei review continue").should_trigger_review,
                    should_continue,
                )
                self.assertIn(
                    f"{done}/1 complete, {1 - done} remaining",
                    run("@reviewsensei review status").reply_body,
                )

    def test_status_reads_ledger_records_and_reports_remaining_batches(self) -> None:
        fp_block = _finding_fp("src/a.py", 10, "Null deref", blocking=True)
        fp_human = _finding_fp("src/b.py", 20, "Check edge case", blocking=False)
        unresolved = _unresolved_record(
            head_sha=HEAD_A,
            op_id="op-main",
            review_status="partial",
            findings=[
                {
                    "path": "src/a.py",
                    "line": 10,
                    "body": "Null deref",
                    "blocking": True,
                    "effective_blocking": True,
                    "fingerprint": fp_block,
                },
                {
                    "path": "src/b.py",
                    "line": 20,
                    "body": "Check edge case",
                    "blocking": False,
                    "effective_blocking": False,
                    "needs_human": True,
                    "fingerprint": fp_human,
                },
            ],
        )
        plan = BatchPlanRecord(
            record_id="plan:op-main",
            operation_id="op-main",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            pr_head_sha=HEAD_A,
            inventory_sha256=INV_SHA_1,
            policy_digest="a" * 64,
            configuration_digest="c" * 64,
            max_provider_calls=4,
            batches=(
                {
                    "batch_id": "batch-1",
                    "primary_hunk_ids": ["h1"],
                    "paths": ["src/a.py"],
                },
                {
                    "batch_id": "batch-2",
                    "primary_hunk_ids": ["h2"],
                    "paths": ["src/c.py"],
                },
            ),
            non_text_changes=({"path": "assets/logo.png", "status": "added"},),
        )
        out_b1 = BatchOutputRecord(
            record_id="out:b1",
            operation_id="op-main",
            batch_id="batch-1",
            plan_sha256=canonical_sha256(record_to_dict(plan)),
            hunk_ids_reviewed=("h1",),
            findings=(),
            summary="Batch 1 ok",
            provider="openai-compatible",
        )
        hint = AdvisoryProgressHint(
            operation_id="op-main",
            recovery_phase="batch_inference",
            cursor_hint=None,
            verified_prefix_count=1,
            verified_prefix_digest="d" * 64,
            last_verified_id="out:b1",
            stall_count=0,
            last_progress_digest="d" * 64,
            transient_error_count=0,
        )
        ms = MaintainerStateRecord(
            record_id="ms-paused",
            operation_id="op-pause",
            pr_head_sha=HEAD_A,
            paused=True,
            actor="alice",
            updated_at="2026-11-29T00:01:00Z",
        )
        comments = [
            _app_comment(format_v6_record_marker(plan), comment_id=1),
            _app_comment(format_v6_record_marker(out_b1), comment_id=2),
            _app_comment(format_v6_record_marker(unresolved), comment_id=3),
            _app_comment(format_v6_record_marker(hint), comment_id=4),
            _app_comment(format_v6_record_marker(ms), comment_id=5),
        ]
        res = execute_v6_maintainer_command(
            body="@reviewsensei review status",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(res.action, "status")
        self.assertFalse(res.applied)
        self.assertTrue(res.paused)
        self.assertIsNone(res.state_record)
        self.assertIn(HEAD_A, res.reply_body)
        self.assertIn("`yes`", res.reply_body)
        self.assertIn("Open blocking findings**: 1", res.reply_body)
        self.assertIn("Open human-decision findings**: 1", res.reply_body)
        self.assertIn("1/2 complete, 1 remaining", res.reply_body)
        self.assertIn("src/c.py", res.reply_body)
        self.assertIn("assets/logo.png", res.reply_body)
        self.assertIn("batch_inference", res.reply_body)

    def test_status_counts_decision_only_partial_batches_as_complete_without_marking_review_complete(
        self,
    ) -> None:
        from review_sensei_github.v6_maintainer_commands import _collect_ledger_snapshot

        from review_sensei.decision_provider import digest as decision_digest

        comment_a = ReviewComment("src/a.py", 10, "Null deref", blocking=True)
        incomplete_dp = {
            "schema_version": "1.0",
            "policy_digest": "a" * 64,
            "input_sha256": decision_digest(
                {
                    "summary": "Batch 1 partial decision",
                    "comments": [comment_a.to_dict()],
                }
            ),
            "inventory_sha256": decision_digest([comment_a.to_dict()]),
            "status": "incomplete",
            "provider": "cloud-ollama",
            "model": "clef",
            "models": [],
            "candidates": [],
            "calls": 1,
            "input_bytes": 128,
            "output_bytes": 64,
            "output_reserved": 0,
            "elapsed_ms": 10,
            "verification_called": False,
        }
        plan = BatchPlanRecord(
            record_id="plan:op-dp",
            operation_id="op-dp",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            pr_head_sha=HEAD_A,
            inventory_sha256=INV_SHA_1,
            policy_digest="a" * 64,
            configuration_digest="c" * 64,
            max_provider_calls=4,
            batches=(
                {
                    "batch_id": "batch-1",
                    "primary_hunk_ids": ["h1"],
                    "paths": ["src/a.py"],
                },
                {
                    "batch_id": "batch-2",
                    "primary_hunk_ids": ["h2"],
                    "paths": ["src/b.py"],
                },
                {
                    "batch_id": "batch-3",
                    "primary_hunk_ids": ["h3"],
                    "paths": ["src/c.py"],
                },
            ),
        )
        plan_sha = canonical_sha256(record_to_dict(plan))
        out_b1 = BatchOutputRecord(
            record_id="out:b1",
            operation_id="op-dp",
            batch_id="batch-1",
            plan_sha256=plan_sha,
            hunk_ids_reviewed=("h1",),
            findings=(comment_a.to_dict(),),
            summary="Batch 1 partial decision",
            provider="openai-compatible",
            review_status="partial",
            decision_pass=incomplete_dp,
        )
        out_b2 = BatchOutputRecord(
            record_id="out:b2",
            operation_id="op-dp",
            batch_id="batch-2",
            plan_sha256=plan_sha,
            hunk_ids_reviewed=("h2",),
            findings=(),
            summary="__partitioned__:" + "e" * 64 + ":1",
            provider="openai-compatible",
            review_status="partial",
        )
        unresolved = _unresolved_record(
            head_sha=HEAD_A,
            op_id="op-dp",
            review_status="partial",
            findings=[comment_a.to_dict()],
        )
        base_comments = [
            _app_comment(format_v6_record_marker(plan), comment_id=1),
            _app_comment(format_v6_record_marker(out_b1), comment_id=2),
            _app_comment(format_v6_record_marker(out_b2), comment_id=3),
            _app_comment(format_v6_record_marker(unresolved), comment_id=4),
        ]

        # When batch-3 is a truly incomplete partial batch (no incomplete decision_pass and not partitioned),
        # only batch-1 and batch-2 count as complete.
        out_b3_truly_incomplete = BatchOutputRecord(
            record_id="out:b3-partial",
            operation_id="op-dp",
            batch_id="batch-3",
            plan_sha256=plan_sha,
            hunk_ids_reviewed=("h3",),
            findings=(),
            summary="Stopped mid-analysis",
            provider="openai-compatible",
            review_status="partial",
        )
        partial_comments = [
            *base_comments,
            _app_comment(
                format_v6_record_marker(out_b3_truly_incomplete), comment_id=5
            ),
        ]
        snap_partial = _collect_ledger_snapshot(
            [
                (1, APP_ID, plan),
                (2, APP_ID, out_b1),
                (3, APP_ID, out_b2),
                (4, APP_ID, unresolved),
                (5, APP_ID, out_b3_truly_incomplete),
            ],
            head_sha=HEAD_A,
        )
        self.assertEqual(
            snap_partial.completed_batch_ids, frozenset({"batch-1", "batch-2"})
        )
        self.assertFalse(snap_partial.has_complete_review)
        res_partial = execute_v6_maintainer_command(
            body="@reviewsensei review status",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=partial_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIn("2/3 complete, 1 remaining", res_partial.reply_body)
        self.assertIn("`src/c.py`", res_partial.reply_body)
        self.assertNotIn(
            "`src/a.py`", res_partial.reply_body.split("Remaining files**:")[1]
        )

        # When batch-3 is also decision-only-partial, all 3 batches report complete with 0 remaining,
        # while has_complete_review stays strictly False (even when review_statuses is absent).
        out_b3_dp = BatchOutputRecord(
            record_id="out:b3-dp",
            operation_id="op-dp",
            batch_id="batch-3",
            plan_sha256=plan_sha,
            hunk_ids_reviewed=("h3",),
            findings=(),
            summary="Batch 3 partial decision",
            provider="openai-compatible",
            review_status="partial",
            decision_pass=incomplete_dp,
        )
        all_dp_comments = [
            *base_comments,
            _app_comment(format_v6_record_marker(out_b3_dp), comment_id=5),
        ]
        res_all_dp = execute_v6_maintainer_command(
            body="@reviewsensei review status",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=all_dp_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIn("3/3 complete, 0 remaining", res_all_dp.reply_body)
        self.assertIn("Remaining files**: none", res_all_dp.reply_body)

        # A saved final envelope does not require any open findings. Only
        # the latest operation on this head should supply triage status.
        empty = _unresolved_record(op_id="op-dp", review_status="partial")
        payload = [{**empty.findings_payload[0], "decision_pass": incomplete_dp}]
        empty = replace(
            empty,
            findings_payload=tuple(payload),
            payload_sha256=canonical_sha256(payload),
        )
        for result, show_triage in (
            (empty, True),
            (_unresolved_record(op_id="op-dp"), False),
        ):
            with self.subTest(final=result.payload_sha256):
                reply = execute_v6_maintainer_command(
                    body="@reviewsensei review status",
                    actor="alice",
                    actor_association="OWNER",
                    actor_user_type="User",
                    head_sha=HEAD_A,
                    comments=[
                        *base_comments[:3],
                        _app_comment(format_v6_record_marker(result), comment_id=4),
                    ],
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                ).reply_body
                self.assertIn("Open blocking findings**: 0", reply)
                self.assertEqual("Decision triage**: incomplete" in reply, show_triage)

        # An interrupted review can have only the authenticated plan and a
        # checkpoint with no findings. No final result has been published.
        for batch3 in (out_b3_truly_incomplete, out_b3_dp):
            with self.subTest(checkpoint=batch3.record_id):
                checkpoint_only = execute_v6_maintainer_command(
                    body="@reviewsensei review status",
                    actor="alice",
                    actor_association="OWNER",
                    actor_user_type="User",
                    head_sha=HEAD_A,
                    comments=[
                        base_comments[0],
                        _app_comment(
                            format_v6_record_marker(replace(out_b1, findings=())),
                            comment_id=2,
                        ),
                        base_comments[2],
                        _app_comment(format_v6_record_marker(batch3), comment_id=5),
                    ],
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                )
                self.assertIn("Open blocking findings**: 0", checkpoint_only.reply_body)
                self.assertIn(
                    "Decision triage**: incomplete", checkpoint_only.reply_body
                )
                self.assertIn(
                    f"@reviewsensei review remaining commit {HEAD_A}",
                    checkpoint_only.reply_body,
                )
                self.assertEqual(
                    "primary_complete=true" in checkpoint_only.reply_body,
                    batch3 is out_b3_dp,
                )

        unresolved_no_status = replace(
            unresolved,
            findings_payload=(
                {
                    "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
                    "review_body": "Summary",
                    "event": "COMMENT",
                    "comments": [],
                    "findings": [comment_a.to_dict()],
                    "provider": "openai-compatible",
                    "model": "gpt-4o-mini",
                    "content_digest": "d" * 64,
                },
            ),
        )
        # Synthetic result without review_status field falls back to checkpoint completion:
        # decision-only-partial checkpoints must NEVER flip has_complete_review to True.
        snap_fallback = _collect_ledger_snapshot(
            [
                (1, APP_ID, plan),
                (2, APP_ID, out_b1),
                (3, APP_ID, out_b2),
                (5, APP_ID, out_b3_dp),
                (99, APP_ID, unresolved_no_status),
            ],
            head_sha=HEAD_A,
        )
        self.assertEqual(
            snap_fallback.completed_batch_ids,
            frozenset({"batch-1", "batch-2", "batch-3"}),
        )
        self.assertFalse(snap_fallback.has_complete_review)

    def test_verify_only_reuses_authenticated_complete_current_result(self) -> None:
        partial = _unresolved_record(head_sha=HEAD_A, review_status="partial")
        complete = _unresolved_record(head_sha=HEAD_A, review_status="complete")
        stale = _unresolved_record(head_sha=HEAD_B, review_status="complete")
        cases = {
            "missing": ([], True),
            "partial": ([_app_comment(format_v6_record_marker(partial))], True),
            "complete": ([_app_comment(format_v6_record_marker(complete))], False),
            "stale_head": ([_app_comment(format_v6_record_marker(stale))], True),
            "foreign_app": (
                [_app_comment(format_v6_record_marker(complete), app_id=APP_ID + 1)],
                True,
            ),
        }
        for name, (comments, trigger) in cases.items():
            with self.subTest(record=name):
                result = execute_v6_maintainer_command(
                    body="@reviewsensei verify",
                    actor="alice",
                    actor_association="OWNER",
                    actor_user_type="User",
                    head_sha=HEAD_A,
                    comments=comments,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                )
                self.assertTrue(result.applied)
                self.assertEqual(result.should_trigger_review, trigger)
                self.assertIn(
                    "fresh verification review"
                    if trigger
                    else "Rechecking the recorded review",
                    result.reply_body or "",
                )

    def test_pause_continue_and_verify_commands(self) -> None:
        # Pause sets paused=True and returns persisted marker comment.
        pause_res = execute_v6_maintainer_command(
            body="@reviewsensei review pause",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=[],
            now_epoch=1_764_200_000.0,
        )
        self.assertEqual(pause_res.action, "pause")
        self.assertTrue(pause_res.applied)
        self.assertTrue(pause_res.paused)
        self.assertFalse(pause_res.should_trigger_review)
        self.assertIsNotNone(pause_res.state_record)
        self.assertIsNotNone(pause_res.state_comment_body)

        comments = [_app_comment(pause_res.state_comment_body or "", comment_id=10)]

        # Verify while paused MUST NOT trigger a review.
        verify_while_paused = execute_v6_maintainer_command(
            body="@reviewsensei verify",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(verify_while_paused.action, "verify")
        self.assertFalse(verify_while_paused.applied)
        self.assertTrue(verify_while_paused.paused)
        self.assertFalse(verify_while_paused.should_trigger_review)
        self.assertEqual(verify_while_paused.diagnostic, "v6_paused_by_maintainer")
        self.assertIn("continue", verify_while_paused.reply_body)

        # Continue on head WITHOUT complete review -> paused=False, should_trigger_review=True.
        cont_incomplete = execute_v6_maintainer_command(
            body="@sensei review continue",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            now_epoch=1_764_200_060.0,
        )
        self.assertEqual(cont_incomplete.action, "continue")
        self.assertTrue(cont_incomplete.applied)
        self.assertFalse(cont_incomplete.paused)
        self.assertTrue(cont_incomplete.should_trigger_review)
        self.assertIsNotNone(cont_incomplete.state_record)

        # Continue on head WITH complete review -> paused=False, should_trigger_review=False.
        complete_rec = _unresolved_record(head_sha=HEAD_A, review_status="complete")
        comments_with_review = [
            *comments,
            _app_comment(format_v6_record_marker(complete_rec), comment_id=11),
        ]
        cont_complete = execute_v6_maintainer_command(
            body="@reviewsensei review continue",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments_with_review,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            now_epoch=1_764_200_090.0,
        )
        self.assertEqual(cont_complete.action, "continue")
        self.assertTrue(cont_complete.applied)
        self.assertFalse(cont_complete.paused)
        self.assertFalse(cont_complete.should_trigger_review)

        # Verify refreshes the recorded head's check and approval without inference.
        comments_unpaused = [
            _app_comment(cont_complete.state_comment_body or "", comment_id=12),
            _app_comment(format_v6_record_marker(complete_rec), comment_id=13),
        ]
        verify_res = execute_v6_maintainer_command(
            body="@reviewsensei verify",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments_unpaused,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(verify_res.action, "verify")
        self.assertTrue(verify_res.applied)
        self.assertFalse(verify_res.paused)
        self.assertFalse(verify_res.should_trigger_review)
        self.assertTrue(verify_res.should_refresh_check)
        self.assertTrue(verify_res.should_recheck_approval)

        # Stale plan / old same-head complete envelope must NOT mark an incomplete re-plan complete.
        replanned = BatchPlanRecord(
            record_id="plan:op-2",
            operation_id="op-2",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            pr_head_sha=HEAD_A,
            inventory_sha256=INV_SHA_1,
            policy_digest="a" * 64,
            configuration_digest="c" * 64,
            max_provider_calls=4,
            batches=(
                {"batch_id": "batch-1", "primary_hunk_ids": ["h1"], "paths": ["a.py"]},
            ),
        )
        stale_plan_out = BatchOutputRecord(
            record_id="out:old",
            operation_id="op-1",
            batch_id="batch-1",
            plan_sha256="f" * 64,
            hunk_ids_reviewed=("h1",),
            findings=(),
            summary="Old plan output",
            provider="openai-compatible",
        )
        replanned_comments = [
            *comments_unpaused,
            _app_comment(format_v6_record_marker(stale_plan_out), comment_id=14),
            _app_comment(format_v6_record_marker(replanned), comment_id=15),
        ]
        cont_replanned = execute_v6_maintainer_command(
            body="@reviewsensei review continue",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=replanned_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(cont_replanned.should_trigger_review)

    def test_override_and_risk_disposition_commands_exact_head_validation(self) -> None:
        fp1 = _finding_fp("src/a.py", 10, "Issue one", blocking=True)
        fp2 = _finding_fp("src/b.py", 20, "Issue two", blocking=True)
        rs_map = assign_finding_identifiers([fp1, fp2])
        rs1 = rs_map[fp1]
        rs2 = rs_map[fp2]

        unresolved_a = _unresolved_record(
            head_sha=HEAD_A,
            op_id="op-a",
            findings=[
                {
                    "path": "src/a.py",
                    "line": 10,
                    "body": "Issue one",
                    "blocking": True,
                    "effective_blocking": True,
                    "fingerprint": fp1,
                },
                {
                    "path": "src/b.py",
                    "line": 20,
                    "body": "Issue two",
                    "blocking": True,
                    "effective_blocking": True,
                    "fingerprint": fp2,
                },
            ],
        )
        comments = [_app_comment(format_v6_record_marker(unresolved_a), comment_id=1)]

        # 1. `override RS-ID1 RS-ID2 acceptable risk`
        res_override = execute_v6_maintainer_command(
            body=f"@reviewsensei override {rs1} {rs2} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            now_epoch=1_764_200_100.0,
        )
        self.assertEqual(res_override.action, "accept-risk")
        self.assertTrue(res_override.applied)
        self.assertTrue(res_override.should_refresh_check)
        self.assertTrue(res_override.should_recheck_approval)
        # Historical IDs can identify one row each. New decisions persist the
        # row's instance, so later siblings cannot inherit the decision.
        self.assertEqual(
            res_override.resolved_fingerprints,
            (
                finding_instance_fingerprint(
                    ReviewComment("src/a.py", 10, "Issue one")
                ),
                finding_instance_fingerprint(
                    ReviewComment("src/b.py", 20, "Issue two")
                ),
            ),
        )
        self.assertIsNotNone(res_override.state_record)

        # Repeating identical disposition on same head dedupes without emitting a duplicate record.
        comments_after_override = [
            *comments,
            _app_comment(res_override.state_comment_body or "", comment_id=2),
        ]
        res_dup = execute_v6_maintainer_command(
            body=f"@reviewsensei override {rs1} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments_after_override,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(res_dup.applied)
        self.assertIsNone(res_dup.state_record)
        self.assertTrue(res_dup.should_refresh_check)
        self.assertTrue(res_dup.should_recheck_approval)

        # A later command reads the App history, changes one decision, and
        # persists a delta. A cold status read still has both decisions.
        res_change = execute_v6_maintainer_command(
            body=f"@sensei dismiss {fp1} --reason independently checked",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments_after_override,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            now_epoch=1_764_200_200.0,
        )
        self.assertTrue(res_change.applied, res_change)
        self.assertIsNotNone(res_change.state_record)
        self.assertEqual(len(res_change.state_record.dispositions), 1)
        status_after_change = execute_v6_maintainer_command(
            body="@reviewsensei review status",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=[
                *comments_after_override,
                _app_comment(res_change.state_comment_body or "", comment_id=3),
            ],
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(
            {
                d.fingerprint: d.action
                for d in status_after_change.updated_state.dispositions
            },
            {
                res_override.resolved_fingerprints[0]: "dismiss",
                res_override.resolved_fingerprints[1]: "accept-risk",
            },
        )

        # 2. `dismiss <fp> --reason ...`, `defer <fp> --reason ...`, `accept-risk <fp> --reason ...`
        for cmd_text, expected_action in (
            (f"@sensei dismiss {fp1} --reason false positive", "dismiss"),
            (f"@sensei defer {fp1[:16]} --reason tracked in issue", "defer"),
            (f"@sensei accept-risk {fp2} --reason bounded input", "accept-risk"),
            (f"@reviewsensei {rs1} is acceptable risk", "accept-risk"),
        ):
            with self.subTest(cmd=cmd_text):
                res = execute_v6_maintainer_command(
                    body=cmd_text,
                    actor="alice",
                    actor_association="OWNER",
                    actor_user_type="User",
                    head_sha=HEAD_A,
                    comments=comments,
                    expected_app_id=APP_ID,
                    expected_bot_login=BOT_LOGIN,
                    expected_bot_user_id=BOT_USER_ID,
                )
                self.assertEqual(res.action, expected_action)
                self.assertTrue(res.applied)
                self.assertTrue(res.should_refresh_check)
                self.assertTrue(res.should_recheck_approval)

        # 3. Unknown target fails cleanly.
        res_missing = execute_v6_maintainer_command(
            body="@reviewsensei override RS-FFFFFF acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(res_missing.applied)
        self.assertIsNone(res_missing.state_record)
        self.assertEqual(res_missing.diagnostic, "v6_disposition_target_not_found")
        self.assertIn("not found", res_missing.reply_body)

        # 4. Target from earlier head (HEAD_A) fails cleanly when invoked on HEAD_B.
        res_stale_head = execute_v6_maintainer_command(
            body=f"@reviewsensei override {rs1} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_B,
            comments=comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(res_stale_head.applied)
        self.assertIsNone(res_stale_head.state_record)
        self.assertEqual(
            res_stale_head.diagnostic, "v6_disposition_target_earlier_head"
        )
        self.assertIn("earlier", res_stale_head.reply_body)

        # 5. Spoofed human UnresolvedResultRecord is ignored; target fails cleanly.
        spoof_comments = [
            _human_comment(format_v6_record_marker(unresolved_a), comment_id=99)
        ]
        res_spoof = execute_v6_maintainer_command(
            body=f"@reviewsensei dismiss {fp1} --reason spoof",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=spoof_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(res_spoof.applied)
        self.assertEqual(res_spoof.diagnostic, "v6_disposition_target_not_found")

        # 6. Minimum prefix length (>= 8) & non-empty reference validation in _resolve_disposition_targets.
        from review_sensei_github.v6_maintainer_commands import (
            _collect_ledger_snapshot,
            _extract_verified_records,
            _resolve_disposition_targets,
        )

        snap = _collect_ledger_snapshot(
            _extract_verified_records(
                comments,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            ),
            head_sha=HEAD_A,
        )
        _, short_diag, _ = _resolve_disposition_targets(
            references=(), fingerprints=(fp1[:7],), snapshot=snap
        )
        self.assertEqual(short_diag, "v6_disposition_target_invalid")
        _, empty_ref_diag, _ = _resolve_disposition_targets(
            references=("   ",), fingerprints=(), snapshot=snap
        )
        self.assertEqual(empty_ref_diag, "v6_disposition_target_invalid")

    def test_unscoped_legacy_output_cannot_supply_a_current_finding_or_alias(
        self,
    ) -> None:
        from review_sensei_github.v6_finding_targets import FindingTargets
        from review_sensei_github.v6_maintainer_commands import _collect_ledger_snapshot

        plan = _one_batch_plan("current")
        finding = ReviewComment("units.txt", 2, "Include the units.", blocking=True)
        alias = "3" * 64
        output = BatchOutputRecord(
            record_id="old-output",
            operation_id=plan.operation_id,
            batch_id="batch-1",
            plan_sha256=canonical_sha256(record_to_dict(plan)),
            hunk_ids_reviewed=("h1",),
            findings=({**finding.to_dict(), "concern": alias},),
            summary="Earlier report",
            provider="fixture",
        )
        records = [(1, APP_ID, plan), (2, APP_ID, output)]
        saved = _unresolved_record(
            op_id=plan.operation_id, findings=[finding.to_dict()]
        )
        with self.assertLogs("review_sensei_github.v6_maintainer_commands"):
            legacy = _collect_ledger_snapshot(records, head_sha=HEAD_A)
            current = _collect_ledger_snapshot(
                [*records, (3, APP_ID, saved)], head_sha=HEAD_A
            )
        self.assertFalse(legacy.findings_on_head)
        self.assertEqual(legacy.completed_batch_ids, {"batch-1"})
        self.assertEqual(len(current.findings_on_head), 1)
        targets = FindingTargets(current.target_history)
        self.assertFalse(targets.matching_prefix(alias, displayed=False))
        self.assertIsNone(targets.unique_instance(alias))
        instance = finding_instance_fingerprint(finding)
        self.assertEqual(targets.unique_instance(instance), instance)

    def test_old_decision_does_not_move_to_a_replacement_on_the_same_head(self) -> None:
        plan = _one_batch_plan("op-old")
        self._assert_old_decision_keeps_its_target(
            replace(plan, batches=({**plan.batches[0], "paths": ["report.txt"]},))
        )

    def test_old_decision_with_a_pathless_checkpoint_keeps_its_target(self) -> None:
        self._assert_old_decision_keeps_its_target(_one_batch_plan("op-old"))

    def _assert_old_decision_keeps_its_target(self, plan: BatchPlanRecord) -> None:
        from review_sensei_github.v6_post_delivery import (
            _apply_maintainer_clearances,
            _review_finding_targets,
        )

        earlier, latest = (
            ReviewComment("report.txt", 3, text, blocking=True)
            for text in ("Include the total.", "Show the unit.")
        )
        concern = finding_lifecycle_for_comment(earlier).fingerprint
        old = MaintainerStateRecord(
            record_id="state-old",
            operation_id="old-command",
            pr_head_sha=HEAD_A,
            paused=False,
            actor="owner",
            updated_at="2026-01-01T00:00:00Z",
            dispositions=(
                {
                    "fingerprint": concern,
                    "action": "dismiss",
                    "reason": "Reviewed",
                    "actor": "owner",
                    "head_sha": HEAD_A,
                    "recorded_at": "2026-01-01T00:00:00Z",
                },
            ),
        )
        output = BatchOutputRecord(
            record_id="old-checkpoint",
            operation_id=plan.operation_id,
            batch_id="batch-1",
            plan_sha256=canonical_sha256(record_to_dict(plan)),
            hunk_ids_reviewed=("h1",),
            findings=(earlier.to_dict(),),
            summary="Earlier report",
            provider="fixture",
        )
        _, parts, manifest = _split_batch_plan_into_parts(plan, input_digest="f" * 64)
        new_plan = replace(plan, record_id="new-plan", operation_id="op-new")
        saved = _unresolved_record(
            op_id=new_plan.operation_id, findings=[latest.to_dict()]
        )
        result = ReviewResult(
            summary="Updated report", provider="fixture", comments=(latest,)
        )
        other_head = _unresolved_record(
            head_sha=HEAD_B, op_id="other-head", findings=[earlier.to_dict()]
        )
        checkpoint = replace(
            output,
            operation_id=new_plan.operation_id,
            plan_sha256=canonical_sha256(record_to_dict(new_plan)),
        )
        for history in (
            (_unresolved_record(findings=[earlier.to_dict()]), new_plan),
            (plan, output, new_plan),
            (*parts, manifest, output, new_plan),
            (new_plan, checkpoint, replace(checkpoint, record_id="retry", attempt=2)),
        ):
            comments = [
                _app_comment(format_v6_record_marker(r), comment_id=i)
                for i, r in enumerate((other_head, *history, old, saved), 1)
            ]
            for scope in (HEAD_A, None):
                state = load_v6_maintainer_state(
                    comments, head_sha=scope, expected_app_id=APP_ID
                )
                effective = _apply_maintainer_clearances(
                    result,
                    (),
                    disposed_fps=state.disposed_fingerprints_for_head(HEAD_A),
                    cleared_human_fps=frozenset(),
                    targets=_review_finding_targets(result, (), state, HEAD_A),
                )
                self.assertTrue(effective.comments[0].blocks_approval)
                self.assertEqual(state.latest_record, old)

            def run(body: str):
                return execute_v6_maintainer_command(
                    body=body,
                    actor="owner",
                    actor_association="OWNER",
                    head_sha=HEAD_A,
                    comments=comments,
                    expected_app_id=APP_ID,
                )

            status = run("@reviewsensei review status").reply_body
            self.assertIn("Open blocking findings**: 1", status)
            self.assertIn("Ambiguous historical dispositions**: 1", status)
            self.assertIn(latest.body, status)
            self.assertNotIn(earlier.body, status)
            ambiguous = run(f"@reviewsensei override RS-{concern[:6]}")
            self.assertEqual(ambiguous.diagnostic, "v6_disposition_target_ambiguous")
            self.assertIsNone(ambiguous.state_record)
            superseded = run(
                f"@reviewsensei override {finding_instance_fingerprint(latest)} "
                f"{finding_instance_fingerprint(earlier)}"
            )
            self.assertEqual(superseded.diagnostic, "v6_disposition_target_superseded")
            self.assertIsNone(superseded.state_record)
            self.assertFalse(superseded.resolved_fingerprints)
            self.assertIn("superseded", superseded.reply_body)
            self.assertIn(finding_instance_fingerprint(earlier), superseded.reply_body)
            self.assertNotIn(
                finding_instance_fingerprint(latest), superseded.reply_body
            )
            self.assertNotIn(earlier.body, superseded.reply_body)
            self.assertNotIn(earlier.path, superseded.reply_body)

        foreign_plan = replace(plan, pr_head_sha=HEAD_B)
        for history in (
            (
                foreign_plan,
                replace(
                    output, plan_sha256=canonical_sha256(record_to_dict(foreign_plan))
                ),
            ),
            (plan, replace(output, operation_id="unrelated")),
            (plan, replace(output, plan_sha256="0" * 64)),
            (plan, replace(output, hunk_ids_reviewed=("elsewhere",))),
        ):
            comments = [
                _app_comment(format_v6_record_marker(r), comment_id=i)
                for i, r in enumerate((*history, new_plan, saved), 1)
            ]
            command = execute_v6_maintainer_command(
                body=f"@reviewsensei override RS-{concern[:6]}",
                actor="owner",
                actor_association="OWNER",
                head_sha=HEAD_A,
                comments=comments,
                expected_app_id=APP_ID,
            )
            self.assertEqual(
                command.resolved_fingerprints, (finding_instance_fingerprint(latest),)
            )

    def test_status_resolves_mixed_ledger_digests_only_when_unique(self) -> None:
        findings = tuple(
            ReviewComment("units.txt", i, f"Include unit {i}.", blocking=True)
            for i in range(1, 5)
        )
        shared = finding_instance_fingerprint(findings[0])
        unique_alias = "d" * 64
        rows = [finding.to_dict() for finding in findings]
        rows[1]["fingerprint"] = shared
        rows[2]["concern"] = unique_alias
        saved = _unresolved_record(findings=rows)
        decisions = MaintainerStateRecord(
            record_id="mixed-state",
            operation_id="mixed-command",
            pr_head_sha=HEAD_A,
            paused=False,
            actor="owner",
            updated_at="2026-01-01T00:00:00Z",
            dispositions=tuple(
                {
                    "fingerprint": digest,
                    "action": "dismiss",
                    "reason": "Reviewed",
                    "actor": "owner",
                    "head_sha": HEAD_A,
                    "recorded_at": "2026-01-01T00:00:00Z",
                }
                for digest in (
                    shared,
                    unique_alias,
                    finding_instance_fingerprint(findings[3]),
                )
            ),
        )
        reply = execute_v6_maintainer_command(
            body="@reviewsensei review status",
            actor="owner",
            actor_association="OWNER",
            head_sha=HEAD_A,
            expected_app_id=APP_ID,
            comments=[
                _app_comment(format_v6_record_marker(r), comment_id=i)
                for i, r in enumerate((saved, decisions), 1)
            ],
        ).reply_body
        self.assertIn("Open blocking findings**: 2", reply)
        self.assertIn("Ambiguous historical dispositions**: 1", reply)
        for finding in findings[:2]:
            self.assertIn(finding.body, reply)
        for finding in findings[2:]:
            self.assertNotIn(finding.body, reply)

    def test_status_uses_the_latest_saved_classification_of_an_instance(self) -> None:
        row = {"path": "report.txt", "line": 2, "body": "Show the unit."}
        history = []
        for i, (blocking, human) in enumerate(
            ((False, False), (True, False), (False, True), (False, False))
        ):
            saved = _unresolved_record(
                op_id=f"review-{i}",
                findings=[
                    {**row, "effective_blocking": blocking, "needs_human": human}
                ],
            )
            envelope = record_to_dict(saved)["findings_payload"][0]
            envelope["carried_forward_findings"] = [
                {**row, "effective_blocking": not blocking, "needs_human": not human}
            ]
            saved = replace(
                saved,
                findings_payload=(envelope,),
                payload_sha256=canonical_sha256([envelope]),
            )
            history.append(
                _app_comment(format_v6_record_marker(saved), comment_id=i + 1)
            )
            status = execute_v6_maintainer_command(
                body="@reviewsensei review status",
                actor="owner",
                actor_association="OWNER",
                head_sha=HEAD_A,
                comments=history,
                expected_app_id=APP_ID,
            ).reply_body
            self.assertIn(f"Open blocking findings**: {int(blocking)}", status)
            self.assertIn(f"Open human-decision findings**: {int(human)}", status)

    def test_full_and_short_display_ids_work_in_the_same_command(self) -> None:
        first, second = (
            ReviewComment("units.txt", i, f"Include unit {i}.", blocking=True)
            for i in (1, 2)
        )
        first_fp, second_fp = map(finding_instance_fingerprint, (first, second))
        alias = first_fp[:16] + ("0" if first_fp[16] != "0" else "1") * 48
        saved = _unresolved_record(
            findings=[first.to_dict(), {**second.to_dict(), "fingerprint": alias}]
        )
        comments = [_app_comment(format_v6_record_marker(saved), comment_id=1)]

        def run(body: str):
            return execute_v6_maintainer_command(
                body=body,
                actor="owner",
                actor_association="OWNER",
                head_sha=HEAD_A,
                comments=comments,
                expected_app_id=APP_ID,
            )

        full_id = f"RS-{first_fp.upper()}"
        short_id = f"RS-{second_fp[:6].upper()}"
        status = run("@reviewsensei review status").reply_body
        self.assertIn(f"`{full_id}` units.txt:1", status)
        self.assertIn(f"`{short_id}` units.txt:2", status)
        ambiguous = run(f"@reviewsensei override {short_id} RS-{first_fp[:16]}")
        self.assertEqual(ambiguous.diagnostic, "v6_disposition_target_ambiguous")
        self.assertIsNone(ambiguous.state_record)
        self.assertEqual(
            run(f"@reviewsensei override {first_fp}").resolved_fingerprints,
            (first_fp,),
        )
        together = run(f"@reviewsensei override {full_id} {short_id}")
        self.assertEqual(together.resolved_fingerprints, (first_fp, second_fp))
        assert together.state_comment_body is not None
        comments.append(_app_comment(together.state_comment_body, comment_id=2))
        self.assertIn(
            "Open blocking findings**: 0", run("@reviewsensei review status").reply_body
        )

    def test_legacy_prefix_collision_and_same_prose_on_opposite_sides(self) -> None:
        left, right = (
            ReviewComment(
                "report.txt", 2, "Use consistent units.", side=side, blocking=True
            )
            for side in ("LEFT", "RIGHT")
        )
        left_fp, right_fp = map(finding_instance_fingerprint, (left, right))
        # A distinct persisted legacy digest shares the left instance's short ID.
        old_right = left_fp[:6] + ("0" if left_fp[6] != "0" else "1") * 58
        rows = [
            left.to_dict(),
            {**right.to_dict(), "fingerprint": old_right},
            left.to_dict(),
        ]
        for order in (rows, list(reversed(rows))):

            def run(body: str, *updates: UnresolvedResultRecord):
                return execute_v6_maintainer_command(
                    body=body,
                    actor="maintainer",
                    actor_association="OWNER",
                    head_sha=HEAD_A,
                    comments=[
                        _app_comment(format_v6_record_marker(r), comment_id=i)
                        for i, r in enumerate(
                            (_unresolved_record(findings=order), *updates), 1
                        )
                    ],
                    expected_app_id=APP_ID,
                )

            short_id = f"RS-{left_fp[:6].upper()}"
            longer_id = f"RS-{left_fp[:8].upper()}"
            status = run("@reviewsensei review status")
            self.assertIn("Open blocking findings**: 2", status.reply_body)
            self.assertIn(f"`{longer_id}` report.txt:2 (LEFT)", status.reply_body)
            self.assertIn(
                f"`RS-{right_fp[:6].upper()}` report.txt:2 (RIGHT)", status.reply_body
            )
            ambiguous = run(f"@reviewsensei override {short_id}")
            self.assertEqual(ambiguous.diagnostic, "v6_disposition_target_ambiguous")
            self.assertIsNone(ambiguous.state_record)
            self.assertEqual(
                run(f"@reviewsensei override {longer_id}").resolved_fingerprints,
                (left_fp,),
            )
            self.assertEqual(
                run(f"@reviewsensei override {old_right}").resolved_fingerprints,
                (right_fp,),
            )

            # Introduce a 16-digit collision in a different eight-digit prefix
            # of the same six-digit family. The previously printed left ID survives.
            added = ReviewComment("report.txt", 3, "Include the total.", blocking=True)
            extended_rows = [
                *order,
                {**added.to_dict(), "fingerprint": old_right[:16] + "f" * 48},
            ]
            update = _unresolved_record(op_id="next", findings=extended_rows)
            self.assertIn(
                f"`{longer_id}` report.txt:2 (LEFT)",
                run("@reviewsensei review status", update).reply_body,
            )
            self.assertEqual(
                run(
                    f"@reviewsensei override {longer_id}", update
                ).resolved_fingerprints,
                (left_fp,),
            )
            collision = run(
                f"@reviewsensei override {longer_id} RS-{old_right[:16]}", update
            )
            self.assertEqual(collision.diagnostic, "v6_disposition_target_ambiguous")
            self.assertIsNone(collision.state_record)
            unprinted = run(f"@reviewsensei override RS-{right_fp[:8]}", update)
            self.assertEqual(unprinted.diagnostic, "v6_disposition_target_not_found")

            # A later alias on the very same finding widens its current label
            # again. Both digests behind the old label still name only the left.
            later_alias = left_fp[:8] + ("0" if left_fp[8] != "0" else "1") * 56
            widened = _unresolved_record(
                op_id="reclassified",
                findings=[*extended_rows, {**left.to_dict(), "concern": later_alias}],
            )
            self.assertIn(
                f"`RS-{left_fp[:10].upper()}`",
                run("@reviewsensei review status", update, widened).reply_body,
            )
            self.assertEqual(
                run(
                    f"@reviewsensei override {longer_id}", update, widened
                ).resolved_fingerprints,
                (left_fp,),
            )

            # The old left ID itself now names two distinct instances.
            sibling = ReviewComment("report.txt", 4, "List the units.", blocking=True)
            collision = run(
                f"@reviewsensei override {longer_id}",
                update,
                _unresolved_record(
                    op_id="last",
                    findings=[
                        *extended_rows,
                        {**sibling.to_dict(), "fingerprint": left_fp[:8] + "f" * 56},
                    ],
                ),
            )
            self.assertEqual(collision.diagnostic, "v6_disposition_target_ambiguous")
            self.assertIsNone(collision.state_record)

    def test_coverage_and_media_acceptance_and_auth_checks(self) -> None:
        plan = BatchPlanRecord(
            record_id="plan:cov",
            operation_id="op-cov",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            pr_head_sha=HEAD_A,
            inventory_sha256=INV_SHA_1,
            policy_digest="a" * 64,
            configuration_digest="c" * 64,
            max_provider_calls=2,
            batches=({"batch_id": "b1", "primary_hunk_ids": ["h1"]},),
        )
        comments = [_app_comment(format_v6_record_marker(plan), comment_id=1)]

        cov_res = execute_v6_maintainer_command(
            body="@reviewsensei accept-coverage-uncertainty --reason generated files only",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            now_epoch=1_764_200_200.0,
        )
        self.assertEqual(cov_res.action, "accept-coverage-uncertainty")
        self.assertTrue(cov_res.applied)
        self.assertTrue(cov_res.should_refresh_check)
        self.assertTrue(cov_res.should_recheck_approval)
        assert cov_res.updated_state is not None
        self.assertTrue(
            cov_res.updated_state.is_coverage_accepted(
                HEAD_A, inventory_sha256=INV_SHA_1
            )
        )
        self.assertFalse(
            cov_res.updated_state.is_coverage_accepted(
                HEAD_A, inventory_sha256="9" * 64
            )
        )
        self.assertFalse(cov_res.updated_state.is_coverage_accepted(HEAD_B))

        # Bare head_sha token matches when inventory_sha256=None, but MUST fail when inventory_sha256 is supplied.
        cov_bare_res = execute_v6_maintainer_command(
            body="@reviewsensei accept-coverage-uncertainty --reason bare",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=[],
            now_epoch=1_764_200_210.0,
        )
        assert cov_bare_res.updated_state is not None
        self.assertTrue(cov_bare_res.updated_state.is_coverage_accepted(HEAD_A))
        self.assertFalse(
            cov_bare_res.updated_state.is_coverage_accepted(
                HEAD_A, inventory_sha256=INV_SHA_1
            )
        )

        media_res = execute_v6_maintainer_command(
            body="@reviewsensei I reviewed the media files and I approve",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
            now_epoch=1_764_200_250.0,
        )
        self.assertEqual(media_res.action, "approve-media")
        self.assertTrue(media_res.applied)
        self.assertTrue(media_res.should_refresh_check)
        self.assertTrue(media_res.should_recheck_approval)
        assert media_res.updated_state is not None
        self.assertTrue(
            media_res.updated_state.is_media_accepted(
                HEAD_A, inventory_sha256=INV_SHA_1
            )
        )
        self.assertFalse(
            media_res.updated_state.is_media_accepted(HEAD_A, inventory_sha256="9" * 64)
        )
        self.assertFalse(media_res.updated_state.is_media_accepted(HEAD_B))

        # Omitting actor_association & actor_user_type fails closed (unauthorized).
        omitted_auth = execute_v6_maintainer_command(
            body="@reviewsensei review pause",
            actor="alice",
            head_sha=HEAD_A,
            comments=[],
        )
        self.assertEqual(omitted_auth.action, "unauthorized")
        self.assertFalse(omitted_auth.applied)
        self.assertEqual(omitted_auth.diagnostic, "v6_unauthorized_maintainer_command")

        # Omitting actor_association while passing actor_user_type="User" also fails closed.
        missing_assoc = execute_v6_maintainer_command(
            body="@reviewsensei review pause",
            actor="alice",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=[],
        )
        self.assertEqual(missing_assoc.action, "unauthorized")
        self.assertFalse(missing_assoc.applied)

        # Unauthorized actor and non-command comments fail cleanly.
        unauth = execute_v6_maintainer_command(
            body="@reviewsensei review pause",
            actor="stranger",
            actor_association="NONE",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=[],
        )
        self.assertEqual(unauth.action, "unauthorized")
        self.assertFalse(unauth.applied)

        non_cmd = execute_v6_maintainer_command(
            body="@reviewsensei can you explain line 10?",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=[],
        )
        self.assertEqual(non_cmd.action, "not-a-command")
        self.assertFalse(non_cmd.applied)

    def _build_multipart_result_records(
        self,
        *,
        operation_id: str,
        head_sha: str,
        findings: list[dict[str, Any]],
        review_status: str = "complete",
        owner: str = OWNER,
        repo: str = REPO,
        pull_request: int = PR_NUMBER,
    ) -> tuple[list[ResultPartRecord], ResultManifestRecord]:
        # Deterministic incompressible padding forces zlib payload across >= 2 evidence-part-v1 chunks.
        incompressible = "".join(
            hashlib.sha256(f"chunk:{i}".encode("utf-8")).hexdigest() for i in range(900)
        )
        envelope = {
            "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
            "review_body": f"Review summary {incompressible}",
            "event": "COMMENT",
            "comments": [
                {
                    "path": f["path"],
                    "line": f.get("line"),
                    "side": f.get("side", "RIGHT"),
                    "body": f["body"],
                }
                for f in findings
            ],
            "findings": findings,
            "provider": "openai-compatible",
            "model": "gpt-4o-mini",
            "review_status": review_status,
            "content_digest": "d" * 64,
        }
        findings_tuple = (envelope,)
        payload_sha256 = canonical_sha256(findings_tuple)
        binding = {
            "repository": f"{owner}/{repo}",
            "repository_id": 12345,
            "pull_request": pull_request,
            "base_sha": BASE_SHA,
            "head_sha": head_sha,
            "policy_digest": "a" * 64,
            "configuration_digest": "c" * 64,
            "generation": 0,
            "producer": f"github-bot:{APP_ID}",
            "purpose": "evidence",
            "schema_version": "1.0",
        }
        envelope_doc = {"findings_payload": [envelope]}
        raw_parts = partition_evidence(envelope_doc, binding=binding, item_count=1)
        self.assertGreaterEqual(len(raw_parts), 2)
        part_recs: list[ResultPartRecord] = []
        storage_ids: list[str] = []
        for idx, part_dict in enumerate(raw_parts):
            rec_id = f"result-part:{operation_id}:{head_sha[:12]}:{idx:03d}"
            storage_ids.append(_partition_storage_id(idx, rec_id))
            part_recs.append(
                ResultPartRecord(
                    record_id=rec_id,
                    operation_id=operation_id,
                    pr_head_sha=head_sha,
                    payload_sha256=payload_sha256,
                    part_index=idx,
                    part_count=len(raw_parts),
                    part_sha256=canonical_sha256(part_dict),
                    part_payload=part_dict,
                )
            )
        manifest_dict = evidence_manifest(
            envelope_doc,
            binding=binding,
            item_count=1,
            parts=raw_parts,
            storage_ids=tuple(storage_ids),
        )
        manifest_rec = ResultManifestRecord(
            record_id=f"result-manifest:{operation_id}:{head_sha[:12]}",
            operation_id=operation_id,
            pr_head_sha=head_sha,
            payload_sha256=payload_sha256,
            part_record_ids=tuple(p.record_id for p in part_recs),
            part_comment_ids=tuple(100 + idx for idx in range(len(part_recs))),
            manifest=manifest_dict,
            required_evidence_digests=(),
        )
        return part_recs, manifest_rec

    def test_multipart_evidence_part_v1_manifest_resolves_with_and_without_pr_coords(
        self,
    ) -> None:
        finding_a = ReviewComment(
            "src/a.py", 12, "Unchecked None return.", blocking=True
        )
        finding_b = ReviewComment(
            "src/b.py", 24, "Missing lock release.", blocking=True
        )
        fp_a = finding_instance_fingerprint(finding_a)
        fp_b = finding_instance_fingerprint(finding_b)
        ids = assign_finding_identifiers([fp_a, fp_b])

        parts, manifest = self._build_multipart_result_records(
            operation_id="op-multipart",
            head_sha=HEAD_A,
            findings=[finding_a.to_dict(), finding_b.to_dict()],
        )
        comments = [
            _app_comment(format_v6_record_marker(rec), comment_id=idx)
            for idx, rec in enumerate((*parts, manifest), 1)
        ]

        # Dry-running with comments only (owner/repo/pull_request omitted) decodes multi-part evidence-part-v1.
        dry_run = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[fp_a]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(dry_run.applied)
        self.assertEqual(dry_run.action, "accept-risk")
        self.assertEqual(dry_run.resolved_fingerprints, (fp_a,))

        # Passing matching PR coordinates succeeds too.
        with_coords = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[fp_b]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments,
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(with_coords.applied)
        self.assertEqual(with_coords.resolved_fingerprints, (fp_b,))

        # Mismatched PR coordinates fail closed and exclude the manifest.
        wrong_repo = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[fp_a]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments,
            owner=OWNER,
            repo="other-repo",
            pull_request=PR_NUMBER,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(wrong_repo.applied)
        self.assertEqual(wrong_repo.diagnostic, "v6_disposition_target_not_found")
        self.assertIn("Excluded 1 saved result manifest", wrong_repo.reply_body)

        # Partial PR coordinates fail closed rather than falling back to unverified binding.
        partial_coords = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[fp_a]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=comments,
            owner=OWNER,
            repo=REPO,
            pull_request=None,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(partial_coords.applied)
        self.assertEqual(partial_coords.diagnostic, "v6_disposition_target_not_found")
        self.assertIn("Excluded 1 saved result manifest", partial_coords.reply_body)

        # Comment URL metadata (as in GitHub REST payloads) enforces PR binding even when coords are omitted.
        matching_url_comments = [
            {
                **c,
                "issue_url": f"https://api.github.com/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}",
            }
            for c in comments
        ]
        url_ok = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[fp_a]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=matching_url_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(url_ok.applied)
        self.assertEqual(url_ok.resolved_fingerprints, (fp_a,))

        cross_pr_url_comments = [
            {
                **c,
                "issue_url": f"https://api.github.com/repos/{OWNER}/{REPO}/issues/{PR_NUMBER + 1}",
            }
            for c in comments
        ]
        cross_pr_rejected = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[fp_a]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=cross_pr_url_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(cross_pr_rejected.applied)
        self.assertEqual(
            cross_pr_rejected.diagnostic, "v6_disposition_target_not_found"
        )
        self.assertIn("Excluded 1 saved result manifest", cross_pr_rejected.reply_body)

        # Conflicting bindings across URL-less in-memory manifests on the same head fail closed.
        other_parts, other_manifest = self._build_multipart_result_records(
            operation_id="op-multipart-other",
            head_sha=HEAD_A,
            findings=[finding_b.to_dict()],
            pull_request=PR_NUMBER + 5,
        )
        mixed_comments = [
            *comments,
            *(
                _app_comment(format_v6_record_marker(rec), comment_id=20 + idx)
                for idx, rec in enumerate((*other_parts, other_manifest), 1)
            ),
        ]
        mixed_rejected = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[fp_a]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=mixed_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(mixed_rejected.applied)
        self.assertEqual(mixed_rejected.diagnostic, "v6_disposition_target_not_found")
        self.assertIn("Excluded 2 saved result manifests", mixed_rejected.reply_body)

        # Conflicting issue_url / html_url across comments or mismatched hosts fail closed.
        conflicting_url_comments = [
            {
                **comments[0],
                "issue_url": f"https://api.github.com/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}",
            },
            {
                **comments[1],
                "issue_url": f"https://api.github.com/repos/{OWNER}/{REPO}/issues/{PR_NUMBER + 1}",
            },
            *comments[2:],
        ]
        mismatched_host_comments = [
            {
                **c,
                "issue_url": f"https://api.github.com/repos/{OWNER}/{REPO}/issues/{PR_NUMBER}",
                "html_url": f"https://evil.example/{OWNER}/{REPO}/pull/{PR_NUMBER}#issuecomment-1",
            }
            for c in comments
        ]
        other_head_parts, other_head_manifest = self._build_multipart_result_records(
            operation_id="op-multipart-head-b",
            head_sha=HEAD_B,
            findings=[finding_b.to_dict()],
            pull_request=PR_NUMBER + 5,
        )
        cross_head_mixed = [
            *comments,
            *(
                _app_comment(format_v6_record_marker(rec), comment_id=40 + idx)
                for idx, rec in enumerate((*other_head_parts, other_head_manifest), 1)
            ),
        ]
        for bad_comments in (
            conflicting_url_comments,
            mismatched_host_comments,
            cross_head_mixed,
        ):
            bad_res = execute_v6_maintainer_command(
                body=f"@reviewsensei override {ids[fp_a]} acceptable risk",
                actor="alice",
                actor_association="OWNER",
                actor_user_type="User",
                head_sha=HEAD_A,
                comments=bad_comments,
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            )
            self.assertFalse(bad_res.applied)
            self.assertEqual(bad_res.diagnostic, "v6_disposition_target_not_found")
            self.assertIn("Excluded 1 saved result manifest", bad_res.reply_body)

    def test_review_remaining_adopted_batches_allow_override_and_preserve_scoping(
        self,
    ) -> None:
        earlier_head_finding = ReviewComment(
            "src/old.py", 5, "Stale commit issue.", blocking=True
        )
        adopted_finding = ReviewComment(
            "src/adopted.py", 18, "SQL injection in adopted batch.", blocking=True
        )
        new_batch_finding = ReviewComment(
            "src/new.py", 33, "Path traversal in remaining batch.", blocking=True
        )
        adopted_fp = finding_instance_fingerprint(adopted_finding)
        new_fp = finding_instance_fingerprint(new_batch_finding)
        earlier_fp = finding_instance_fingerprint(earlier_head_finding)
        ids = assign_finding_identifiers([adopted_fp, new_fp, earlier_fp])

        earlier_head_rec = _unresolved_record(
            head_sha=HEAD_B,
            op_id="op-head-b",
            findings=[earlier_head_finding.to_dict()],
        )

        # Initial run on HEAD_A planned 2 batches, completed batch-1, stopped on batch-2.
        plan_init = BatchPlanRecord(
            record_id="plan:op-init",
            operation_id="op-init",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            pr_head_sha=HEAD_A,
            inventory_sha256=INV_SHA_1,
            policy_digest="a" * 64,
            configuration_digest="c" * 64,
            max_provider_calls=1,
            batches=(
                {
                    "batch_id": "batch-1",
                    "primary_hunk_ids": ["h1"],
                    "paths": ["src/adopted.py"],
                },
                {
                    "batch_id": "batch-2",
                    "primary_hunk_ids": ["h2"],
                    "paths": ["src/new.py"],
                },
            ),
        )
        plan_init_sha = canonical_sha256(record_to_dict(plan_init))
        out_b1 = BatchOutputRecord(
            record_id="out:op-init:b1",
            operation_id="op-init",
            batch_id="batch-1",
            plan_sha256=plan_init_sha,
            hunk_ids_reviewed=("h1",),
            findings=(adopted_finding.to_dict(),),
            summary="Batch 1 complete",
            provider="openai-compatible",
        )
        stop_b2 = BatchAttemptRecord(
            record_id="att:op-init:b2",
            operation_id="op-init",
            batch_id="batch-2",
            attempt=1,
            plan_sha256=plan_init_sha,
            status="partial",
            provider_calls=1,
            diagnostic="v6_batch_partial:provider-call-budget",
        )

        # `@reviewsensei review remaining` on HEAD_A adopts batch-1 and completes batch-2.
        plan_rem = replace(
            plan_init,
            record_id="plan:op-remaining",
            operation_id="op-remaining",
        )
        plan_rem_sha = canonical_sha256(record_to_dict(plan_rem))
        out_b2 = BatchOutputRecord(
            record_id="out:op-remaining:b2",
            operation_id="op-remaining",
            batch_id="batch-2",
            plan_sha256=plan_rem_sha,
            hunk_ids_reviewed=("h2",),
            findings=(new_batch_finding.to_dict(),),
            summary="Batch 2 complete",
            provider="openai-compatible",
        )

        # 1. Even BEFORE result-manifest lands (latest_result is None), adopted batch-1 is current!
        pre_manifest_comments = [
            _app_comment(format_v6_record_marker(rec), comment_id=idx)
            for idx, rec in enumerate(
                (earlier_head_rec, plan_init, out_b1, stop_b2, plan_rem, out_b2), 1
            )
        ]
        pre_status = execute_v6_maintainer_command(
            body="@reviewsensei review status",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=pre_manifest_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIn("Open blocking findings**: 2", pre_status.reply_body)
        self.assertIn("2/2 complete, 0 remaining", pre_status.reply_body)

        pre_override = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[adopted_fp]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=pre_manifest_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(pre_override.applied)
        self.assertEqual(pre_override.resolved_fingerprints, (adopted_fp,))

        # 2. AFTER review remaining publishes multi-part evidence-part-v1 result-manifest + receipt:
        parts, manifest = self._build_multipart_result_records(
            operation_id="op-remaining",
            head_sha=HEAD_A,
            findings=[adopted_finding.to_dict(), new_batch_finding.to_dict()],
        )
        intent = WriteIntentRecord(
            record_id="intent:op-remaining",
            operation_id="op-remaining",
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256=manifest.payload_sha256,
            target_digest="t-rem",
        )
        receipt = CompletionReceiptRecord(
            record_id="receipt:op-remaining",
            operation_id="op-remaining",
            writer_epoch=1,
            github_effect_id=6120456402,
            payload_sha256=manifest.payload_sha256,
            completed_at="2026-11-30T21:00:00Z",
        )
        published_comments = [
            *pre_manifest_comments,
            *(
                _app_comment(format_v6_record_marker(rec), comment_id=10 + idx)
                for idx, rec in enumerate((*parts, manifest, intent, receipt), 1)
            ),
        ]

        override_adopted = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[adopted_fp]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=published_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(override_adopted.applied)
        self.assertEqual(override_adopted.resolved_fingerprints, (adopted_fp,))

        override_new = execute_v6_maintainer_command(
            body=f"@reviewsensei accept-risk {new_fp} --reason bounded",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=published_comments,
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(override_new.applied)
        self.assertEqual(override_new.resolved_fingerprints, (new_fp,))

        # Earlier commit head finding STILL fails with v6_disposition_target_earlier_head.
        stale_head = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[earlier_fp]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=published_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(stale_head.applied)
        self.assertEqual(stale_head.diagnostic, "v6_disposition_target_earlier_head")

        # 3. Closed prior publication window or re-dispatched batch on same head is NOT adopted.
        closed_intent = WriteIntentRecord(
            record_id="intent:op-init",
            operation_id="op-init",
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="pr_review_publish",
            payload_sha256="e" * 64,
            target_digest="t-init",
        )
        rescan_plan = replace(
            plan_init, record_id="plan:rescan", operation_id="op-rescan"
        )
        rescan_after_closed = [
            _app_comment(format_v6_record_marker(rec), comment_id=idx)
            for idx, rec in enumerate(
                (plan_init, out_b1, closed_intent, rescan_plan), 1
            )
        ]
        superseded_closed = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[adopted_fp]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=rescan_after_closed,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(superseded_closed.applied)
        self.assertEqual(
            superseded_closed.diagnostic, "v6_disposition_target_superseded"
        )

        redispatch_b1 = BatchDispatchRecord(
            record_id="disp:op-rescan:b1",
            operation_id="op-rescan",
            batch_id="batch-1",
            attempt=1,
            plan_sha256=canonical_sha256(record_to_dict(rescan_plan)),
            prompt_sha256="f" * 64,
            generation=1,
        )
        rescan_dispatched = [
            _app_comment(format_v6_record_marker(rec), comment_id=idx)
            for idx, rec in enumerate(
                (plan_init, out_b1, rescan_plan, redispatch_b1), 1
            )
        ]
        superseded_redispatch = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[adopted_fp]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=rescan_dispatched,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertFalse(superseded_redispatch.applied)
        self.assertEqual(
            superseded_redispatch.diagnostic, "v6_disposition_target_superseded"
        )

        # 4. A CompletionReceiptRecord / WriteIntentRecord from an earlier head (HEAD_B)
        # or non-publication intent on HEAD_A must NOT close op-init on HEAD_A.
        other_head_intent = WriteIntentRecord(
            record_id="intent:other-head",
            operation_id="op-init",
            writer_epoch=1,
            pr_head_sha=HEAD_B,
            effect_kind="pr_review_publish",
            payload_sha256="e" * 64,
            target_digest="t-other",
        )
        other_head_receipt = CompletionReceiptRecord(
            record_id="receipt:other-head",
            operation_id="op-init",
            writer_epoch=1,
            github_effect_id=999999,
            payload_sha256="e" * 64,
            completed_at="2026-11-30T20:00:00Z",
        )
        reply_intent_head_a = WriteIntentRecord(
            record_id="intent:reply-head-a",
            operation_id="op-init",
            writer_epoch=1,
            pr_head_sha=HEAD_A,
            effect_kind="issue_reply",
            payload_sha256="f" * 64,
            target_digest="t-reply",
        )
        still_adoptable_comments = [
            _app_comment(format_v6_record_marker(rec), comment_id=idx)
            for idx, rec in enumerate(
                (
                    plan_init,
                    out_b1,
                    other_head_intent,
                    other_head_receipt,
                    reply_intent_head_a,
                    plan_rem,
                    out_b2,
                ),
                1,
            )
        ]
        still_adoptable = execute_v6_maintainer_command(
            body=f"@reviewsensei override {ids[adopted_fp]} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=still_adoptable_comments,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(still_adoptable.applied)
        self.assertEqual(still_adoptable.resolved_fingerprints, (adopted_fp,))

    def test_status_ignores_out_of_batch_findings_in_batch_output_record(self) -> None:
        plan = BatchPlanRecord(
            record_id="plan:oob",
            operation_id="op-oob",
            base_sha=BASE_SHA,
            merge_base_sha=BASE_SHA,
            pr_head_sha=HEAD_A,
            inventory_sha256="a" * 64,
            policy_digest="b" * 64,
            configuration_digest="c" * 64,
            max_provider_calls=4,
            batches=(
                {
                    "batch_id": "batch-1",
                    "primary_hunk_ids": ["h1"],
                    "paths": ["src/a.py"],
                },
            ),
        )
        out_b1 = BatchOutputRecord(
            record_id="out:oob",
            operation_id="op-oob",
            batch_id="batch-1",
            plan_sha256=canonical_sha256(record_to_dict(plan)),
            hunk_ids_reviewed=("h1",),
            findings=(
                {
                    "path": "src/a.py",
                    "line": 1,
                    "side": "RIGHT",
                    "body": "In-batch real blocker",
                    "blocking": True,
                    "effective_blocking": True,
                    "needs_human": False,
                },
                {
                    "path": "src/other.py",
                    "line": None,
                    "side": "FILE",
                    "body": "Out-of-batch false blocker",
                    "blocking": True,
                    "effective_blocking": True,
                    "needs_human": False,
                },
            ),
            summary="Batch 1 ok",
            provider="openai-compatible",
        )
        res = execute_v6_maintainer_command(
            body="@reviewsensei review status",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=[
                _app_comment(format_v6_record_marker(plan), comment_id=1),
                _app_comment(format_v6_record_marker(out_b1), comment_id=2),
            ],
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(res.action, "status")
        self.assertIn("Open blocking findings**: 1", res.reply_body)

        # Also assert directly that _collect_ledger_snapshot keeps only src/a.py.
        from review_sensei_github.v6_maintainer_commands import _collect_ledger_snapshot

        snap = _collect_ledger_snapshot(
            [
                (1, APP_ID, plan),
                (2, APP_ID, out_b1),
            ],
            head_sha=HEAD_A,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual([f.path for f in snap.findings_on_head], ["src/a.py"])

        # Unknown batch_id not present in latest_plan fails closed.
        unknown_batch_out = BatchOutputRecord(
            record_id="out:unknown-batch",
            operation_id="op-oob",
            batch_id="batch-unknown",
            plan_sha256=canonical_sha256(record_to_dict(plan)),
            hunk_ids_reviewed=("h1",),
            findings=(
                {
                    "path": "src/a.py",
                    "line": 1,
                    "side": "RIGHT",
                    "body": "Should be ignored because batch_id is unknown",
                    "blocking": True,
                    "effective_blocking": True,
                    "needs_human": False,
                },
            ),
            summary="Unknown batch",
            provider="openai-compatible",
        )
        res_unknown = execute_v6_maintainer_command(
            body="@reviewsensei review status",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=[
                _app_comment(format_v6_record_marker(plan), comment_id=1),
                _app_comment(format_v6_record_marker(unknown_batch_out), comment_id=3),
            ],
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(res_unknown.action, "status")
        self.assertIn("Open blocking findings**: 0", res_unknown.reply_body)

        # A plan batch lacking a valid paths scope also fails closed with a warning.
        unscoped_plan = replace(
            plan,
            record_id="plan:unscoped",
            operation_id="op-unscoped",
            batches=({"batch_id": "batch-1", "primary_hunk_ids": ["h1"]},),
        )
        unscoped_out = BatchOutputRecord(
            record_id="out:unscoped-batch",
            operation_id="op-unscoped",
            batch_id="batch-1",
            plan_sha256=canonical_sha256(record_to_dict(unscoped_plan)),
            hunk_ids_reviewed=("h1",),
            findings=(
                {
                    "path": "src/a.py",
                    "line": 1,
                    "side": "RIGHT",
                    "body": "Should be ignored because batch has no paths scope",
                    "blocking": True,
                    "effective_blocking": True,
                    "needs_human": False,
                },
            ),
            summary="Unscoped batch",
            provider="openai-compatible",
        )
        with self.assertLogs(
            "review_sensei_github.v6_maintainer_commands", level="WARNING"
        ) as logs:
            res_unscoped = execute_v6_maintainer_command(
                body="@reviewsensei review status",
                actor="alice",
                actor_association="OWNER",
                actor_user_type="User",
                head_sha=HEAD_A,
                comments=[
                    _app_comment(format_v6_record_marker(unscoped_plan), comment_id=4),
                    _app_comment(format_v6_record_marker(unscoped_out), comment_id=5),
                ],
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            )
        self.assertEqual(res_unscoped.action, "status")
        self.assertIn("Open blocking findings**: 0", res_unscoped.reply_body)
        self.assertTrue(any("batch-1" in msg for msg in logs.output))

        # Rename alias_paths on a batch are honored alongside paths while unrelated paths stay dropped.
        rename_plan = replace(
            plan,
            record_id="plan:rename",
            operation_id="op-rename",
            batches=(
                {
                    "batch_id": "batch-1",
                    "primary_hunk_ids": ["h1"],
                    "paths": ["src/new_a.py"],
                    "alias_paths": ["src/old_a.py"],
                },
            ),
        )
        rename_out = BatchOutputRecord(
            record_id="out:rename",
            operation_id="op-rename",
            batch_id="batch-1",
            plan_sha256=canonical_sha256(record_to_dict(rename_plan)),
            hunk_ids_reviewed=("h1",),
            findings=(
                {
                    "path": "src/old_a.py",
                    "line": 1,
                    "side": "LEFT",
                    "body": "In-batch finding on renamed old path",
                    "blocking": True,
                    "effective_blocking": True,
                    "needs_human": False,
                },
                {
                    "path": "src/other.py",
                    "line": None,
                    "side": "FILE",
                    "body": "Out-of-batch finding on unrelated path",
                    "blocking": True,
                    "effective_blocking": True,
                    "needs_human": False,
                },
            ),
            summary="Rename batch",
            provider="openai-compatible",
        )
        res_rename = execute_v6_maintainer_command(
            body="@reviewsensei review status",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_A,
            comments=[
                _app_comment(format_v6_record_marker(rename_plan), comment_id=6),
                _app_comment(format_v6_record_marker(rename_out), comment_id=7),
            ],
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(res_rename.action, "status")
        self.assertIn("Open blocking findings**: 1", res_rename.reply_body)
        rename_snap = _collect_ledger_snapshot(
            [(6, APP_ID, rename_plan), (7, APP_ID, rename_out)],
            head_sha=HEAD_A,
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertEqual(
            [f.path for f in rename_snap.findings_on_head], ["src/old_a.py"]
        )

        # Cross-plan miss: an output bound to a superseded unscoped plan fails closed
        # even when a newer scoped plan defines the same batch_id.
        with self.assertLogs(
            "review_sensei_github.v6_maintainer_commands", level="WARNING"
        ) as cross_logs:
            res_cross = execute_v6_maintainer_command(
                body="@reviewsensei review status",
                actor="alice",
                actor_association="OWNER",
                actor_user_type="User",
                head_sha=HEAD_A,
                comments=[
                    _app_comment(format_v6_record_marker(unscoped_plan), comment_id=8),
                    _app_comment(format_v6_record_marker(unscoped_out), comment_id=9),
                    _app_comment(format_v6_record_marker(plan), comment_id=10),
                ],
                expected_app_id=APP_ID,
                expected_bot_login=BOT_LOGIN,
                expected_bot_user_id=BOT_USER_ID,
            )
        self.assertEqual(res_cross.action, "status")
        self.assertIn("Open blocking findings**: 0", res_cross.reply_body)
        self.assertTrue(any("out:unscoped-batch" in msg for msg in cross_logs.output))

    def test_comparison_renames_logs_and_does_not_cache_transient_error(self) -> None:
        from types import SimpleNamespace

        from review_sensei_github.errors import GitHubHTTPError
        from review_sensei_github.v6_maintainer_commands import _collect_ledger_snapshot

        plan = replace(
            _one_batch_plan("op-cmp"),
            batches=(
                {
                    "batch_id": "batch-1",
                    "primary_hunk_ids": ["h1"],
                    "paths": ["src/new.py"],
                },
            ),
        )
        plan_sha = canonical_sha256(record_to_dict(plan))
        out1 = BatchOutputRecord(
            record_id="out:cmp-1",
            operation_id="op-cmp",
            batch_id="batch-1",
            plan_sha256=plan_sha,
            hunk_ids_reviewed=("h1",),
            findings=(
                {
                    "path": "src/old.py",
                    "line": 1,
                    "side": "LEFT",
                    "body": "Renamed finding",
                    "blocking": True,
                    "effective_blocking": True,
                    "needs_human": False,
                },
            ),
            summary="Batch 1",
            provider="openai-compatible",
        )
        out2 = replace(out1, record_id="out:cmp-2", attempt=2)

        calls = 0

        class _FakeClient:
            def execute(self, *args: Any, **kwargs: Any) -> Any:
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise GitHubHTTPError("transient 502", http_status=502)
                return SimpleNamespace(
                    status=200,
                    body=(
                        "diff --git a/src/old.py b/src/new.py\n"
                        "rename from src/old.py\nrename to src/new.py\n"
                    ),
                )

        with self.assertLogs(
            "review_sensei_github.v6_maintainer_commands", level="WARNING"
        ) as logs:
            snap = _collect_ledger_snapshot(
                [(1, APP_ID, plan), (2, APP_ID, out1), (3, APP_ID, out2)],
                head_sha=HEAD_A,
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                dual_client=_FakeClient(),  # type: ignore[arg-type]
                expected_app_id=APP_ID,
            )
        self.assertEqual(calls, 2)
        self.assertTrue(any("compare diff" in msg for msg in logs.output))
        self.assertEqual([f.path for f in snap.findings_on_head], ["src/old.py"])
        self.assertTrue(snap.rename_lookup_failed)

        # When compare keeps failing on current out-of-scope checkpoints, verify/status
        # fail closed: status warns + reports v6_rename_lookup_unverified and verify skips approval.
        class _AlwaysFailClient:
            def execute(self, *args: Any, **kwargs: Any) -> Any:
                raise GitHubHTTPError("compare unavailable", http_status=503)

        comments = [
            _app_comment(format_v6_record_marker(plan), comment_id=1),
            _app_comment(format_v6_record_marker(out1), comment_id=2),
        ]
        with self.assertLogs(
            "review_sensei_github.v6_maintainer_commands", level="WARNING"
        ):
            status_failed = execute_v6_maintainer_command(
                body="@reviewsensei review status",
                actor="alice",
                actor_association="OWNER",
                actor_user_type="User",
                head_sha=HEAD_A,
                comments=comments,
                dual_client=_AlwaysFailClient(),  # type: ignore[arg-type]
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                expected_app_id=APP_ID,
            )
            verify_failed = execute_v6_maintainer_command(
                body="@reviewsensei verify",
                actor="alice",
                actor_association="OWNER",
                actor_user_type="User",
                head_sha=HEAD_A,
                comments=comments,
                dual_client=_AlwaysFailClient(),  # type: ignore[arg-type]
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                expected_app_id=APP_ID,
            )
        self.assertEqual(status_failed.diagnostic, "v6_rename_lookup_unverified")
        self.assertIn("rename_lookup_failed", status_failed.reply_body)
        self.assertEqual(verify_failed.diagnostic, "v6_rename_lookup_unverified")
        self.assertFalse(verify_failed.should_recheck_approval)
        self.assertTrue(verify_failed.should_trigger_review)

        # Current pathless legacy plan checkpoints also fail closed (no auto-approval).
        pathless_plan = _one_batch_plan("op-pathless-cur")
        pathless_out = BatchOutputRecord(
            record_id="out:pathless-cur",
            operation_id="op-pathless-cur",
            batch_id="batch-1",
            plan_sha256=canonical_sha256(record_to_dict(pathless_plan)),
            hunk_ids_reviewed=("h1",),
            findings=(
                {
                    "path": "src/a.py",
                    "line": 1,
                    "side": "RIGHT",
                    "body": "Pathless current finding",
                    "blocking": True,
                    "effective_blocking": True,
                    "needs_human": False,
                },
            ),
            summary="Pathless batch",
            provider="openai-compatible",
        )
        with self.assertLogs(
            "review_sensei_github.v6_maintainer_commands", level="WARNING"
        ):
            verify_pathless = execute_v6_maintainer_command(
                body="@reviewsensei verify",
                actor="alice",
                actor_association="OWNER",
                actor_user_type="User",
                head_sha=HEAD_A,
                comments=[
                    _app_comment(format_v6_record_marker(pathless_plan), comment_id=10),
                    _app_comment(format_v6_record_marker(pathless_out), comment_id=11),
                ],
                expected_app_id=APP_ID,
            )
        self.assertEqual(verify_pathless.diagnostic, "v6_batch_scope_unverified")
        self.assertFalse(verify_pathless.should_recheck_approval)
        self.assertTrue(verify_pathless.should_trigger_review)

        # Compare returning 200 with a valid no-renames diff drops out-of-batch
        # findings without setting rename_lookup_failed; malformed 200 diff fails closed.
        class _NoRenameDiffClient:
            def execute(self, *args: Any, **kwargs: Any) -> Any:
                return SimpleNamespace(
                    status=200,
                    body=(
                        "diff --git a/src/new.py b/src/new.py\n"
                        "--- a/src/new.py\n+++ b/src/new.py\n@@ -1 +1 @@\n-a\n+b\n"
                    ),
                )

        no_rename_snap = _collect_ledger_snapshot(
            [(1, APP_ID, plan), (2, APP_ID, out1)],
            head_sha=HEAD_A,
            owner=OWNER,
            repo=REPO,
            pull_request=PR_NUMBER,
            dual_client=_NoRenameDiffClient(),  # type: ignore[arg-type]
            expected_app_id=APP_ID,
        )
        self.assertFalse(no_rename_snap.rename_lookup_failed)
        self.assertEqual(no_rename_snap.findings_on_head, ())

        class _InvalidDiffClient:
            def execute(self, *args: Any, **kwargs: Any) -> Any:
                return SimpleNamespace(status=200, body="not a unified diff")

        with self.assertLogs(
            "review_sensei_github.v6_maintainer_commands", level="WARNING"
        ):
            invalid_snap = _collect_ledger_snapshot(
                [(1, APP_ID, plan), (2, APP_ID, out1)],
                head_sha=HEAD_A,
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                dual_client=_InvalidDiffClient(),  # type: ignore[arg-type]
                expected_app_id=APP_ID,
            )
        self.assertTrue(invalid_snap.rename_lookup_failed)
        self.assertTrue(invalid_snap.unverified_current_batch_scope)

        # Oversized compare diff exceeds the fixed byte cap and fails closed.
        class _OversizedDiffClient:
            def execute(self, *args: Any, **kwargs: Any) -> Any:
                return SimpleNamespace(
                    status=200,
                    body=(
                        "diff --git a/src/old.py b/src/new.py\n"
                        "rename from src/old.py\nrename to src/new.py\n"
                        + ("+x = 1\n" * 200_000)
                    ),
                )

        with self.assertLogs(
            "review_sensei_github.v6_maintainer_commands", level="WARNING"
        ) as cap_logs:
            oversized_snap = _collect_ledger_snapshot(
                [(1, APP_ID, plan), (2, APP_ID, out1)],
                head_sha=HEAD_A,
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                dual_client=_OversizedDiffClient(),  # type: ignore[arg-type]
                expected_app_id=APP_ID,
            )
        self.assertTrue(oversized_snap.rename_lookup_failed)
        self.assertTrue(oversized_snap.unverified_current_batch_scope)
        self.assertTrue(any("exceeds byte cap" in msg for msg in cap_logs.output))

        # Stale-batch compare failure (latest_result already finalized) must still
        # block approval recheck when rename comparison fails.
        clean_latest = _unresolved_record(op_id="op-clean-latest", findings=[])
        with self.assertLogs(
            "review_sensei_github.v6_maintainer_commands", level="WARNING"
        ):
            stale_verify = execute_v6_maintainer_command(
                body="@reviewsensei verify",
                actor="alice",
                actor_association="OWNER",
                actor_user_type="User",
                head_sha=HEAD_A,
                comments=[
                    _app_comment(format_v6_record_marker(plan), comment_id=20),
                    _app_comment(format_v6_record_marker(out1), comment_id=21),
                    _app_comment(format_v6_record_marker(clean_latest), comment_id=22),
                ],
                dual_client=_AlwaysFailClient(),  # type: ignore[arg-type]
                owner=OWNER,
                repo=REPO,
                pull_request=PR_NUMBER,
                expected_app_id=APP_ID,
            )
        self.assertEqual(stale_verify.diagnostic, "v6_rename_lookup_unverified")
        self.assertFalse(stale_verify.should_recheck_approval)

    def test_cleared_carried_forward_disposition_survives_previous_path_rename(
        self,
    ) -> None:
        from review_sensei_github.v6_finding_history import (
            PriorFinding,
            reconcile_prior_findings,
        )
        from review_sensei_github.v6_post_delivery import (
            _carried_forward_gate_flags,
            _review_finding_targets,
        )

        old_comment = ReviewComment(
            "src/old_name.py",
            10,
            "Validate non-empty token.",
            side="RIGHT",
            blocking=True,
            effective_blocking=True,
        )
        prior_fp = finding_lifecycle_for_comment(old_comment).fingerprint
        prior = PriorFinding(
            fingerprint=prior_fp,
            path="src/old_name.py",
            line=10,
            side="RIGHT",
            body="Validate non-empty token.",
            blocking=True,
            effective_blocking=True,
            prior_head_sha=HEAD_A,
        )
        reconciled = reconcile_prior_findings(
            prior_head_sha=HEAD_A,
            prior_findings=(prior,),
            merged_result=ReviewResult(
                "Clean", (), "fixture", review_status="complete"
            ),
            review_renames={"src/old_name.py": "src/new_name.py"},
        )
        self.assertEqual(len(reconciled.carried_forward_findings), 1)
        carried_pf = reconciled.carried_forward_findings[0]
        self.assertEqual(carried_pf.path, "src/new_name.py")
        self.assertEqual(carried_pf.fingerprint, prior_fp)

        carried_row = carried_pf.to_dict()
        env = {
            "_v6_review_envelope": "reviewsensei:v6:review_envelope:v1",
            "review_body": "Summary",
            "event": "COMMENT",
            "comments": [],
            "findings": [],
            "carried_forward_findings": [carried_row],
            "provider": "openai-compatible",
            "model": "gpt-4o-mini",
            "review_status": "complete",
            "content_digest": "d" * 64,
        }
        rec = UnresolvedResultRecord(
            record_id="res-cf-rename",
            operation_id="op-cf-rename",
            pr_head_sha=HEAD_B,
            payload_sha256=canonical_sha256([env]),
            findings_payload=(env,),
            required_evidence_digests=(),
        )
        override_res = execute_v6_maintainer_command(
            body=f"@reviewsensei accept-risk {prior_fp} --reason verified safe",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_B,
            comments=[_app_comment(format_v6_record_marker(rec), comment_id=1)],
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(override_res.applied)
        self.assertEqual(override_res.resolved_fingerprints, (carried_pf.instance,))
        assert override_res.state_comment_body is not None
        assert override_res.updated_state is not None

        # Displayed RS-id under the renamed path also resolves directly to carried_pf.instance.
        displayed_rs = f"RS-{carried_pf.instance[:6].upper()}"
        override_by_rs = execute_v6_maintainer_command(
            body=f"@reviewsensei override {displayed_rs} acceptable risk",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_B,
            comments=[_app_comment(format_v6_record_marker(rec), comment_id=1)],
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertTrue(override_by_rs.applied)
        self.assertEqual(override_by_rs.resolved_fingerprints, (carried_pf.instance,))

        status_res = execute_v6_maintainer_command(
            body="@reviewsensei review status",
            actor="alice",
            actor_association="OWNER",
            actor_user_type="User",
            head_sha=HEAD_B,
            comments=[
                _app_comment(format_v6_record_marker(rec), comment_id=1),
                _app_comment(override_res.state_comment_body, comment_id=2),
            ],
            expected_app_id=APP_ID,
            expected_bot_login=BOT_LOGIN,
            expected_bot_user_id=BOT_USER_ID,
        )
        self.assertIn("Open blocking findings**: 0", status_res.reply_body)

        targets = _review_finding_targets(
            ReviewResult("Clean", (), "fixture", review_status="complete"),
            (),
            maintainer_state=override_res.updated_state,
            head_sha=HEAD_B,
            carried=((carried_pf, carried_row),),
        )
        cf_blk, cf_hum = _carried_forward_gate_flags(
            env,
            ((carried_pf, carried_row),),
            targets,
            disposed_fps=override_res.updated_state.disposed_fingerprints_for_head(
                HEAD_B
            ),
        )
        self.assertFalse(cf_blk)
        self.assertFalse(cf_hum)

        # Even when a displayed target instance differs from pf.instance, clearing
        # the displayed target instance clears the carried-forward gate.
        from unittest import mock

        from review_sensei_github.v6_finding_targets import FindingTarget

        displayed_inst = "f" * 64
        self.assertNotEqual(displayed_inst, carried_pf.instance)
        with mock.patch(
            "review_sensei_github.v6_post_delivery.FindingTarget.for_comment",
            return_value=FindingTarget(displayed_inst, frozenset({prior_fp})),
        ):
            aliased_targets = _review_finding_targets(
                ReviewResult("Clean", (), "fixture", review_status="complete"),
                (),
                carried=((carried_pf, carried_row),),
            )
            alias_blk, alias_hum = _carried_forward_gate_flags(
                env,
                ((carried_pf, carried_row),),
                aliased_targets,
                disposed_fps=frozenset({displayed_inst}),
            )
        self.assertFalse(alias_blk)
        self.assertFalse(alias_hum)

    def test_status_comment_surfaces_partial_decision_triage_guidance(self) -> None:
        from review_sensei_github.v6_maintainer_commands import (
            V6MaintainerState,
            _format_status_reply,
            _LedgerHeadSnapshot,
        )

        snap = _LedgerHeadSnapshot(
            head_sha=HEAD_A,
            findings_on_head=(),
            target_history=(),
            targets_other_heads=(),
            has_complete_review=False,
            inventory_sha256="a" * 64,
            batch_plans=(),
            completed_batch_ids=frozenset(),
            non_text_changes=(),
            batch_outputs=(),
            progress_hints=(),
            unresolved_records=(),
            review_statuses=("partial",),
            excluded_manifests=0,
            excluded_plan_manifests=0,
            latest_decision_pass={
                "schema_version": "2.0",
                "status": "incomplete",
                "primary_complete": True,
                "partial_reasons": ["budget_exhausted"],
                "candidates": [{"status": "unprocessed"}],
            },
        )
        reply = _format_status_reply(snapshot=snap, state=V6MaintainerState())
        self.assertIn("Decision triage**: incomplete (`primary_complete=true`", reply)
        self.assertIn(f"@reviewsensei review remaining commit {HEAD_A}", reply)
        self.assertIn("@reviewsensei accept-coverage-uncertainty --reason", reply)

        # Human-reviewed candidates have no Decision work for review remaining.
        assessed = replace(
            snap,
            latest_decision_pass={
                "status": "incomplete",
                "primary_complete": True,
                "partial_reasons": ["human_review_required"],
                "candidates": [
                    {"status": "assessed", "verification": "insufficient_evidence"},
                    {"status": "assessed", "verification": "not_requested"},
                ],
            },
        )
        reply = _format_status_reply(snapshot=assessed, state=V6MaintainerState())
        self.assertIn("Decision triage**: incomplete (`primary_complete=true`", reply)
        self.assertNotIn("@reviewsensei review remaining", reply)
        self.assertIn("@reviewsensei accept-coverage-uncertainty --reason", reply)

    def test_status_reply_bounds_findings_and_dispositions_within_utf8_budget(
        self,
    ) -> None:
        from review_sensei_github.v6_finding_targets import FindingTarget
        from review_sensei_github.v6_maintainer_commands import (
            MAX_STATUS_REPLY_BYTES,
            V6MaintainerDisposition,
            V6MaintainerState,
            _format_status_reply,
            _LedgerHeadSnapshot,
            _VerifiedFinding,
        )

        findings = []
        targets = []
        for idx in range(400):
            inst = f"{idx:064x}"
            target = FindingTarget(inst, frozenset({inst}))
            targets.append(target)
            findings.append(
                _VerifiedFinding(
                    target=target,
                    path=f"src/module_{idx}.py",
                    line=idx + 1,
                    side="RIGHT",
                    blocking=True,
                    needs_human=False,
                    head_sha=HEAD_A,
                    body=(
                        f"Finding {idx} — verify multi-byte boundary ⚠️ "
                        + "detail " * 20
                    ),
                )
            )
        dispositions = tuple(
            V6MaintainerDisposition(
                fingerprint=f"{1000 + idx:064x}",
                action="dismiss",
                reason="Checked",
                actor="octocat",
                head_sha=HEAD_A,
                recorded_at="2026-12-31T00:00:00Z",
                finding_reference=f"RS-{idx:06X}",
            )
            for idx in range(25)
        )
        state = V6MaintainerState(head_sha=HEAD_A, dispositions=dispositions)
        snap = _LedgerHeadSnapshot(
            head_sha=HEAD_A,
            findings_on_head=tuple(findings),
            target_history=tuple(targets),
            targets_other_heads=(),
            has_complete_review=False,
            inventory_sha256="a" * 64,
            batch_plans=(),
            completed_batch_ids=frozenset(),
            non_text_changes=(
                {
                    "path": "assets/logo.png",
                    "status": "binary",
                    "disposition": "binary",
                },
            ),
            batch_outputs=(),
            progress_hints=(),
            unresolved_records=(),
            review_statuses=("partial",),
            excluded_manifests=0,
            excluded_plan_manifests=0,
            latest_decision_pass={
                "schema_version": "2.0",
                "status": "incomplete",
                "primary_complete": True,
                "partial_reasons": ["budget_exhausted"],
                "candidates": [{"status": "unprocessed"}],
            },
        )
        reply = _format_status_reply(snapshot=snap, state=state)
        self.assertLessEqual(len(reply.encode("utf-8")), MAX_STATUS_REPLY_BYTES)
        self.assertIn("- **Open blocking findings**: 400", reply)
        self.assertIn("- **Recorded dispositions**: 25", reply)
        self.assertIn("(+5 more)", reply)
        self.assertIn("more open findings omitted", reply)
        self.assertIn("- **Batches**:", reply)
        self.assertIn("- **Remaining files**:", reply)
        self.assertIn("- **Next steps**:", reply)

    def test_status_reply_preserves_recovery_instructions_when_non_finding_details_exceed_budget(
        self,
    ) -> None:
        from review_sensei_github.v6_maintainer_commands import (
            MAX_STATUS_REPLY_BYTES,
            V6MaintainerState,
            _format_status_reply,
            _LedgerHeadSnapshot,
        )

        # Construct non-finding details (remaining files + unsupported hunk guidance)
        # that individually exceed MAX_STATUS_REPLY_BYTES with zero findings.
        non_text_changes = tuple(
            {
                "path": f"src/deep_{idx}/" + ("segment_" * 750) + f"file_{idx}.py",
                "status": "partial",
                "disposition": "unsupported_hunk",
                "unsupported_hunks": [
                    {
                        "old_start": 10 + idx,
                        "old_count": 5,
                        "new_start": 20 + idx,
                        "new_count": 8,
                    }
                ],
            }
            for idx in range(10)
        )
        snap = _LedgerHeadSnapshot(
            head_sha=HEAD_A,
            findings_on_head=(),
            target_history=(),
            targets_other_heads=(),
            has_complete_review=False,
            inventory_sha256="b" * 64,
            batch_plans=(),
            completed_batch_ids=frozenset(),
            non_text_changes=non_text_changes,
            batch_outputs=(),
            progress_hints=(),
            unresolved_records=(),
            review_statuses=("partial",),
            excluded_manifests=2,
            excluded_plan_manifests=1,
            latest_decision_pass={
                "schema_version": "2.0",
                "status": "incomplete",
                "primary_complete": True,
                "partial_reasons": ["budget_exhausted"],
                "candidates": [{"status": "unprocessed"}],
            },
        )
        reply = _format_status_reply(snapshot=snap, state=V6MaintainerState())
        self.assertLessEqual(len(reply.encode("utf-8")), MAX_STATUS_REPLY_BYTES)
        self.assertIn(
            "- **Decision triage**: incomplete (`primary_complete=true`; primary code review finished)",
            reply,
        )
        self.assertIn(
            f"- **Next steps**: Comment `@reviewsensei review remaining commit {HEAD_A}`",
            reply,
        )
        rem_lines = [
            line
            for line in reply.splitlines()
            if line.startswith("- **Remaining files**:")
        ]
        self.assertEqual(len(rem_lines), 1)
        self.assertEqual(rem_lines[0].count("`") % 2, 0)
        self.assertIn("...(truncated)", reply)


if __name__ == "__main__":
    unittest.main()
