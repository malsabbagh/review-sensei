from __future__ import annotations

import json
import os
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from review_sensei.baseline import (
    MAX_HISTORY_BASELINE_BYTES,
    MAX_HISTORY_ENVELOPE_RESERVE_BYTES,
    BaselineFinding,
    ReviewBaseline,
    admission_context_document,
    admission_context_from_document,
    baseline_from_history_document,
    baseline_history_document,
    plan_verification_scope,
)
from review_sensei.context import MAX_CACHE_METADATA_ITEMS, ReviewContextCacheKey
from review_sensei.convergence import ReviewConvergencePolicy
from review_sensei.errors import ReviewInputError
from review_sensei.schemas import validate_public_document
from review_sensei.session import (
    MAX_CONVERGENCE_HISTORY_BYTES,
    MAX_DURABLE_BLOCKER_COUNT,
    MAX_SESSION_RECORD_BYTES,
    MAX_SESSION_TTL,
    MAX_STORED_CONTINUATION_GRANTS,
    MIN_SESSION_TTL,
    InMemorySessionLedger,
    LocalSessionLedger,
    SessionIdentity,
    SessionLoadResult,
    SessionRecord,
    blocker_set_digest,
    complete_session_round,
    convergence_progress_blocker_markers,
    convergence_progress_blocker_sets,
    migrate_session_document,
    prepare_session_round,
    resolve_local_session_ledger,
    session_reservation_id,
)

try:
    from session_fixture_clock import SESSION_FIXTURE_NOW, SessionFixtureClockMixin
except ModuleNotFoundError:
    from tests.support.session_fixture_clock import (
        SESSION_FIXTURE_NOW,
        SessionFixtureClockMixin,
    )


FIXED_NOW = SESSION_FIXTURE_NOW
IDENTITY = SessionIdentity("owner/repo", 136, repository_id=99)


class SessionRecordTests(unittest.TestCase):
    @staticmethod
    def _grant(**overrides: object) -> dict[str, object]:
        value: dict[str, object] = {
            "command_id": "comment-1",
            "actor": "alice",
            "head_sha": "a" * 40,
            "policy_digest": "b" * 64,
            "issued_at": "2026-09-19T12:00:00Z",
            "expires_at": "2026-09-19T13:30:00Z",
            "consumed_reservation_id": None,
            "consumed_generation": None,
        }
        value.update(overrides)
        return value

    def test_retained_continuation_grant_requires_paired_consumption_state(self):
        record = SessionRecord.create(
            IDENTITY,
            now=FIXED_NOW,
            expires_at="2026-09-19T14:00:00Z",
            continuation_grants=[
                self._grant(
                    consumed_reservation_id="abcd1234",
                    consumed_generation=None,
                )
            ],
        )
        with self.assertRaisesRegex(ReviewInputError, "failed schema validation"):
            SessionRecord.from_dict(record.to_dict())

    def test_retained_continuation_grants_round_trip_verbatim(self):
        record = SessionRecord.create(
            IDENTITY,
            now=FIXED_NOW,
            expires_at="2026-09-19T14:00:00Z",
            continuation_grants=[self._grant()],
        )
        reloaded = SessionRecord.from_dict(record.to_dict())
        self.assertEqual(
            [dict(grant) for grant in reloaded.continuation_grants],
            [self._grant()],
        )

    def test_retained_continuation_grant_history_bound_is_enforced(self):
        grants = [
            self._grant(
                command_id=f"grant-{index + 1}",
                head_sha=f"{index + 1:040x}",
            )
            for index in range(MAX_STORED_CONTINUATION_GRANTS)
        ]
        record = SessionRecord.create(
            IDENTITY,
            now=FIXED_NOW,
            expires_at="2026-09-19T14:00:00Z",
            continuation_grants=grants,
        )
        self.assertEqual(
            len(record.continuation_grants), MAX_STORED_CONTINUATION_GRANTS
        )
        with self.assertRaisesRegex(ReviewInputError, "configured bound"):
            SessionRecord.create(
                IDENTITY,
                now=FIXED_NOW,
                expires_at="2026-09-19T14:00:00Z",
                continuation_grants=[
                    *grants,
                    self._grant(command_id="grant-over-bound", head_sha="f" * 40),
                ],
            )

    @staticmethod
    def _history() -> dict[str, object]:
        baseline = ReviewBaseline(
            cache_key=ReviewContextCacheKey(
                repository="owner/repo",
                pull_request=136,
                base_sha="a" * 40,
                head_sha="b" * 40,
                engine="ollama",
                model="test",
                profile="default",
                stage_digest="c" * 64,
                context_digest="d" * 64,
                learning_digest="e" * 64,
            ),
            policy_digest="f" * 64,
            complete=True,
            coverage_complete=True,
            findings=(
                BaselineFinding(
                    fingerprint="1" * 64,
                    resolution_criterion="2" * 64,
                    concern="3" * 64,
                    path="src/example.py",
                    symbol="run",
                    defect_kind="bug",
                    generation=1,
                    blocking=True,
                ),
            ),
            reviewed_paths=("src/example.py",),
        )
        return {
            "state": "completed",
            "baseline": baseline_history_document(baseline),
            "progress": [{"event": "completed", "generation": 1}],
            "provenance": {"ledger_digest": "0" * 64},
        }

    def test_untrusted_history_is_bounded_by_bytes_not_only_field_caps(self):
        # The schema bounds every member of the envelope, but only the
        # validation seam can bound its encoded size. A document whose fields
        # all satisfy the schema must still be refused when the envelope
        # exceeds the component bound.
        history = self._history()
        baseline = history["baseline"]
        assert isinstance(baseline, dict)
        baseline["reviewed_paths"] = [
            f"src/{'a' * 200}_{index}.py" for index in range(80)
        ]
        record = SessionRecord.create(IDENTITY, now=FIXED_NOW)
        document = record.to_dict()
        document["convergence_history"] = history
        with self.assertRaisesRegex(ReviewInputError, "exceeds the configured bound"):
            SessionRecord.from_dict(document)

    def test_history_is_inside_the_integrity_boundary(self):
        history = self._history()
        record = SessionRecord.create(
            IDENTITY, now=FIXED_NOW, convergence_history=history
        )
        # The envelope is covered by record_sha256: changing the history alone
        # must fail the integrity check, not silently parse.
        tampered = record.to_dict()
        tampered["convergence_history"]["progress"] = [  # type: ignore[index]
            {"event": "completed", "generation": 2}
        ]
        with self.assertRaisesRegex(ReviewInputError, "integrity"):
            SessionRecord.from_dict(tampered)
        changed = self._history()
        changed["progress"] = [{"event": "completed", "generation": 2}]
        other = SessionRecord.create(
            IDENTITY, now=FIXED_NOW, convergence_history=changed
        )
        self.assertNotEqual(record.record_sha256, other.record_sha256)

    def test_history_requires_the_current_digest_shape(self):
        # An upgrade path re-serializes an older record with an envelope. It
        # must not keep the legacy or operator-paused payload, which computes a
        # digest that does not include the history.
        record = SessionRecord.create(
            IDENTITY, now=FIXED_NOW, convergence_history=self._history()
        )
        # A legacy shape is already refused by the C6-field guard; the
        # operator-paused shape is refused by the history guard added here.
        with self.assertRaisesRegex(ReviewInputError, "has C6 fields"):
            replace(record, _digest_shape_input="legacy")
        with self.assertRaisesRegex(ReviewInputError, "current digest shape"):
            replace(record, _digest_shape_input="operator-paused")

    def test_legacy_record_gains_a_covered_history_in_place(self):
        legacy = SessionRecord.create(IDENTITY, now=FIXED_NOW)
        upgraded = legacy.evolve(now=FIXED_NOW, convergence_history=self._history())
        restored = SessionRecord.from_dict(upgraded.to_dict())
        self.assertEqual(restored.convergence_history, self._history())
        tampered = upgraded.to_dict()
        tampered["convergence_history"]["state"] = "invalidated"  # type: ignore[index]
        with self.assertRaisesRegex(ReviewInputError, "integrity"):
            SessionRecord.from_dict(tampered)

    def test_history_envelope_bounds_findings_to_the_adr_limit(self):
        findings = tuple(
            BaselineFinding(
                fingerprint=f"{index:064x}",
                resolution_criterion="2" * 64,
                concern="3" * 64,
                path=f"src/example{index}.py",
                symbol="run",
                defect_kind="bug",
                generation=1,
                blocking=index == 5,
            )
            for index in range(1, 6)
        )
        baseline = ReviewBaseline(
            cache_key=ReviewContextCacheKey(
                repository="owner/repo",
                pull_request=136,
                base_sha="a" * 40,
                head_sha="b" * 40,
                engine="ollama",
                model="test",
                profile="default",
                stage_digest="c" * 64,
                context_digest="d" * 64,
                learning_digest="e" * 64,
            ),
            policy_digest="f" * 64,
            complete=True,
            coverage_complete=True,
            findings=findings,
            reviewed_paths=("src/example.py",),
        )
        document = baseline_history_document(baseline)
        self.assertEqual(len(baseline_from_history_document(document).findings), 5)
        # Selection is deterministic and content-derived rather than dependent
        # on provider ordering or on how many retries the run took.
        self.assertEqual(
            [
                item.fingerprint
                for item in baseline_from_history_document(document).findings
            ],
            sorted(finding.fingerprint for finding in findings),
        )
        history = {
            "state": "completed",
            "baseline": document,
            "progress": [{"event": "completed", "generation": 1}],
            "provenance": {"ledger_digest": "0" * 64},
        }
        record = SessionRecord.create(
            IDENTITY, now=FIXED_NOW, convergence_history=history
        )
        # What Python writes must satisfy the published schema, so a later
        # untrusted-document read cannot fail on the record Python itself
        # produced.
        validate_public_document(record.to_dict(), "session-record")
        self.assertEqual(
            SessionRecord.from_dict(record.to_dict()).convergence_history, history
        )

    def test_bounded_convergence_history_round_trips_and_is_integrity_covered(self):
        history = self._history()
        record = SessionRecord.create(
            IDENTITY, now=FIXED_NOW, convergence_history=history
        )
        restored = SessionRecord.from_dict(record.to_dict())
        self.assertEqual(restored.convergence_history, history)
        self.assertEqual(
            baseline_from_history_document(restored.convergence_history["baseline"]),
            baseline_from_history_document(history["baseline"]),
        )
        tampered = record.to_dict()
        tampered["convergence_history"]["state"] = "recovery-required"  # type: ignore[index]
        with self.assertRaisesRegex(ReviewInputError, "integrity"):
            SessionRecord.from_dict(tampered)

    def test_f2_three_finding_history_remains_read_compatible(self):
        history = self._history()
        baseline = history["baseline"]
        assert isinstance(baseline, dict)
        findings = baseline["findings"]
        assert isinstance(findings, list)
        for index in (2, 3):
            finding = dict(findings[0])
            finding["fingerprint"] = str(index) * 64
            finding["resolution_criterion"] = chr(96 + index) * 64
            finding["concern"] = ("e", "f")[index - 2] * 64
            findings.append(finding)
        record = SessionRecord.create(
            IDENTITY, now=FIXED_NOW, convergence_history=history
        )
        restored = SessionRecord.from_dict(record.to_dict())
        restored_baseline = restored.convergence_history["baseline"]
        assert isinstance(restored_baseline, dict)
        self.assertEqual(len(restored_baseline["findings"]), 3)

    def test_history_retains_three_canonical_admitted_blocker_sets_within_bound(self):
        history = self._history()
        first = blocker_set_digest(("1" * 64, "2" * 64))
        second = blocker_set_digest(("3" * 64,))
        third = blocker_set_digest(("1" * 64, "2" * 64))
        history["progress"] = [
            {
                "event": "completed",
                "generation": generation,
                "blocker_set_sha256": digest,
                "blocker_count": count,
                "transaction_id": str(generation) * 64,
            }
            for generation, (digest, count) in enumerate(
                (first, second, third), start=1
            )
        ]
        encoded = json.dumps(history, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        self.assertLessEqual(len(encoded), MAX_CONVERGENCE_HISTORY_BYTES)
        record = SessionRecord.create(
            IDENTITY, now=FIXED_NOW, convergence_history=history
        )
        validate_public_document(record.to_dict(), "session-record")
        self.assertEqual(
            convergence_progress_blocker_sets(record.convergence_history),
            (first, second, third),
        )

    def test_repository_realistic_checkpoint_fits_the_component_bound(self):
        # A minimal fixture cannot detect a component bound that the reserved
        # F3 writer shape already exceeds: identities in the recorded shape are
        # real digests and paths, not one-character placeholders. This fixture
        # mirrors a real hosted checkpoint (two findings with paths and symbols,
        # three identity-bearing markers, and the twenty-four reviewed paths of
        # a multi-file pull request) so a bound that no real completion can
        # satisfy fails here instead of on the next hosted run.
        reviewed = (
            "src/review_sensei/baseline.py",
            "src/review_sensei/cli.py",
            "src/review_sensei/context.py",
            "src/review_sensei/convergence.py",
            "src/review_sensei/conversation.py",
            "src/review_sensei/coverage.py",
            "src/review_sensei/disposition.py",
            "packages/python/review-sensei-github/src/review_sensei_github/v6_fresh_analysis.py",
            "packages/python/review-sensei-github/src/review_sensei_github/approval.py",
            "packages/python/review-sensei-github/src/review_sensei_github/v6_recovery_engine.py",
            "packages/python/review-sensei-github/src/review_sensei_github/v6_recovery_ledger.py",
            "src/review_sensei/schemas/session-record.schema.json",
            "src/review_sensei/service.py",
            "src/review_sensei/session.py",
            "src/review_sensei/workflow_inputs.py",
            ".github/workflows/review-sensei-review.yml",
            ".github/workflows/review-sensei-v6.yml",
            "docs/adr/0053-bounded-durable-convergence-history.md",
            "docs/architecture.md",
            "tests/test_v6_fresh_analysis.py",
            "tests/test_session_ledger.py",
            "tests/test_workflow.py",
            "scripts/check_release_version.py",
            "packages/npm/cli/package.json",
        )
        baseline = ReviewBaseline(
            cache_key=ReviewContextCacheKey(
                repository="owner/repo",
                pull_request=169,
                base_sha="1a9e4eb" + "0" * 33,
                head_sha="ee67051" + "0" * 33,
                engine="anthropic",
                model="claude-sonnet-4-6",
                profile="merge-focused",
                stage_digest="a1" * 32,
                context_digest="b2" * 32,
                learning_digest="c3" * 32,
            ),
            policy_digest="d4" * 32,
            complete=True,
            coverage_complete=True,
            findings=(
                BaselineFinding(
                    fingerprint="e5" * 32,
                    resolution_criterion="f6" * 32,
                    concern="a7" * 32,
                    path="src/review_sensei/session.py",
                    symbol="SessionRecord.from_dict",
                    defect_kind="bug",
                    generation=3,
                    blocking=True,
                ),
                BaselineFinding(
                    fingerprint="b8" * 32,
                    resolution_criterion="c9" * 32,
                    concern="da" * 32,
                    path="packages/python/review-sensei-github/src/review_sensei_github/v6_recovery_ledger.py",
                    symbol="SessionRecord.to_dict",
                    defect_kind="bug",
                    generation=3,
                    blocking=False,
                ),
            ),
            reviewed_paths=reviewed,
        )
        blocker_sets = (
            blocker_set_digest(("ab" * 32,)),
            blocker_set_digest(("cd" * 32, "ef" * 32)),
            blocker_set_digest(("ab" * 32,)),
        )
        history = {
            "state": "completed",
            "baseline": baseline_history_document(baseline),
            "progress": [
                {
                    "event": "completed",
                    "generation": generation,
                    "blocker_set_sha256": digest,
                    "blocker_count": count,
                    "transaction_id": f"{generation:02x}" * 32,
                }
                for generation, (digest, count) in enumerate(blocker_sets, start=1)
            ],
            "provenance": {"ledger_digest": "12" * 32},
        }
        encoded = json.dumps(history, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        self.assertLessEqual(len(encoded), MAX_CONVERGENCE_HISTORY_BYTES)
        record = SessionRecord.create(
            IDENTITY, now=FIXED_NOW, convergence_history=history
        )
        validate_public_document(record.to_dict(), "session-record")
        restored = SessionRecord.from_dict(record.to_dict())
        self.assertEqual(restored.convergence_history, history)
        restored_baseline = restored.convergence_history["baseline"]
        assert isinstance(restored_baseline, dict)
        # The persisted projection orders path evidence by value, so the
        # stored history cannot depend on provider or traversal ordering.
        self.assertEqual(restored_baseline["reviewed_paths"], sorted(reviewed))
        self.assertTrue(restored_baseline["coverage_complete"])
        self.assertEqual(len(restored_baseline["findings"]), 2)
        self.assertEqual(
            convergence_progress_blocker_sets(restored.convergence_history),
            blocker_sets,
        )

    def test_oversized_path_evidence_is_narrowed_within_the_component_bound(self):
        # A pull request can carry more reviewed-path evidence than the
        # envelope reserves. Refusing the checkpoint would strand a live
        # session record that can never advance, so the writer narrows the
        # persisted projection and reports the narrowed baseline as
        # incomplete: a dropped path must never read as a complete reviewed
        # scope, by this engine or by a reader released before the projection
        # was narrowed (ADR 0053).
        reviewed = tuple(
            f"src/review_sensei/generated/package_{index:03d}/module_{index:03d}.py"
            for index in range(MAX_CACHE_METADATA_ITEMS)
        )
        related = tuple(
            f"src/review_sensei/generated/package_{index:03d}/helper_{index:03d}.py"
            for index in range(32)
        )
        cache_key = ReviewContextCacheKey(
            repository="owner/repo",
            pull_request=169,
            base_sha="a" * 40,
            head_sha="b" * 40,
            engine="anthropic",
            model="claude-sonnet-4-6",
            profile="merge-focused",
            stage_digest="c" * 64,
            context_digest="d" * 64,
            learning_digest="e" * 64,
        )
        baseline = ReviewBaseline(
            cache_key=cache_key,
            policy_digest="f" * 64,
            complete=True,
            coverage_complete=True,
            # The F2 read shape: a rolling upgrade can still carry three.
            findings=tuple(
                BaselineFinding(
                    fingerprint=f"{index:02x}" * 32,
                    resolution_criterion=f"{index + 16:02x}" * 32,
                    concern=f"{index + 32:02x}" * 32,
                    path="src/review_sensei/session.py",
                    symbol="SessionRecord.from_dict",
                    defect_kind="bug",
                    generation=3,
                    blocking=True,
                )
                for index in range(3)
            ),
            reviewed_paths=reviewed,
            related_paths=related,
        )
        document = baseline_history_document(baseline)
        encoded_document = json.dumps(
            document, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        self.assertLessEqual(len(encoded_document), MAX_HISTORY_BASELINE_BYTES)
        restored_document = baseline_from_history_document(document)
        self.assertTrue(restored_document.coverage_complete)
        retained = list(restored_document.reviewed_paths)
        self.assertEqual(retained, sorted(reviewed))
        # The projection depends on content, not on call order or retries.
        self.assertEqual(baseline_history_document(baseline), document)
        history = {
            "state": "completed",
            "baseline": document,
            "progress": [
                {
                    "event": "completed",
                    "generation": generation,
                    "blocker_set_sha256": f"{generation:02x}" * 32,
                    "blocker_count": MAX_DURABLE_BLOCKER_COUNT,
                    "transaction_id": f"{generation + 16:02x}" * 32,
                }
                for generation in range(1, 4)
            ],
            "provenance": {"ledger_digest": "12" * 32},
        }
        # The narrowed projection plus the envelope's own framing stays inside
        # the component bound, which is what the reserve is measured against.
        encoded = json.dumps(history, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        self.assertLessEqual(len(encoded), MAX_CONVERGENCE_HISTORY_BYTES)
        record = SessionRecord.create(
            IDENTITY, now=FIXED_NOW, convergence_history=history
        )
        validate_public_document(record.to_dict(), "session-record")
        restored = SessionRecord.from_dict(record.to_dict())
        restored_baseline = baseline_from_history_document(
            restored.convergence_history["baseline"]
        )
        self.assertTrue(restored_baseline.complete)
        self.assertTrue(restored_baseline.coverage_complete)
        self.assertEqual(restored_baseline.reviewed_paths, tuple(retained))
        scope = plan_verification_scope(
            policy=ReviewConvergencePolicy(mode="merge-focused"),
            baseline=restored_baseline,
            current_key=cache_key,
            changed_paths=("src/review_sensei/session.py",),
        )
        self.assertEqual(scope.status, "incompatible")
        self.assertEqual(scope.invalidation_reason, "policy-change")
        self.assertEqual(scope.coverage_mode, "fallback-full")
        self.assertIsNone(scope.incremental)
        self.assertFalse(scope.late_admission_required)

    def test_small_path_evidence_is_never_narrowed(self):
        history = self._history()
        baseline = baseline_from_history_document(history["baseline"])
        self.assertTrue(baseline.coverage_complete)
        self.assertEqual(baseline.reviewed_paths, ("src/example.py",))

    def test_history_budget_parity_with_the_session_envelope(self):
        self.assertEqual(
            MAX_HISTORY_BASELINE_BYTES + MAX_HISTORY_ENVELOPE_RESERVE_BYTES,
            MAX_CONVERGENCE_HISTORY_BYTES,
        )

    def test_legacy_progress_cannot_supply_blocker_identity(self):
        self.assertEqual(convergence_progress_blocker_sets(self._history()), ())

    def test_malformed_progress_marker_fails_closed(self):
        history = self._history()
        history["progress"] = [
            {
                "event": "completed",
                "generation": 1,
                "blocker_set_sha256": "not-a-sha256",
                "blocker_count": 1,
            }
        ]
        with self.assertRaisesRegex(
            ReviewInputError, "session convergence blocker digest is invalid"
        ):
            convergence_progress_blocker_sets(history)

    def test_progress_marker_projection_retains_owner_across_placeholders(self):
        history = self._history()
        history["progress"] = [
            {
                "event": "completed",
                "generation": 1,
                "blocker_set_sha256": "a" * 64,
                "blocker_count": 1,
            },
            {"event": "completed", "generation": 2},
            {
                "event": "completed",
                "generation": 3,
                "blocker_set_sha256": "b" * 64,
                "blocker_count": 1,
                "transaction_id": "c" * 64,
            },
        ]
        self.assertEqual(
            convergence_progress_blocker_markers(history),
            (("a" * 64, 1, None), ("b" * 64, 1, "c" * 64)),
        )

    def test_convergence_history_rejects_unknown_nested_fields(self):
        history = self._history()
        baseline = history["baseline"]
        assert isinstance(baseline, dict)
        findings = baseline["findings"]
        assert isinstance(findings, list)
        findings[0]["untrusted"] = "field"
        with self.assertRaisesRegex(ReviewInputError, "persisted baseline"):
            SessionRecord.create(IDENTITY, now=FIXED_NOW, convergence_history=history)

    def test_convergence_history_requires_lifecycle_and_provenance_fields(self):
        history = self._history()
        del history["provenance"]
        with self.assertRaisesRegex(ReviewInputError, "unknown fields"):
            SessionRecord.create(IDENTITY, now=FIXED_NOW, convergence_history=history)

    def test_completed_convergence_history_requires_a_baseline(self):
        history = self._history()
        del history["baseline"]
        with self.assertRaisesRegex(ReviewInputError, "requires a baseline"):
            SessionRecord.create(IDENTITY, now=FIXED_NOW, convergence_history=history)

    def test_non_completed_convergence_history_rejects_a_baseline(self):
        invalidated = self._history()
        invalidated["state"] = "invalidated"
        with self.assertRaisesRegex(
            ReviewInputError, "only valid for a completed state"
        ):
            SessionRecord.create(
                IDENTITY, now=FIXED_NOW, convergence_history=invalidated
            )
        recovery = self._history()
        recovery["state"] = "recovery-required"
        recovery["baseline"] = None
        with self.assertRaisesRegex(
            ReviewInputError, "only valid for a completed state"
        ):
            SessionRecord.create(IDENTITY, now=FIXED_NOW, convergence_history=recovery)

    def test_baseline_reconstruction_rejects_unclosed_shapes(self):
        document = self._history()["baseline"]
        assert isinstance(document, dict)
        # An extra cache_key field must not be silently dropped.
        broken = json.loads(json.dumps(document))
        broken["cache_key"]["engine_extra"] = "field"
        with self.assertRaisesRegex(ReviewInputError, "invalid shape"):
            baseline_from_history_document(broken)
        # A missing cache_key field must not be silently coerced.
        broken = json.loads(json.dumps(document))
        del broken["cache_key"]["model"]
        with self.assertRaisesRegex(ReviewInputError, "invalid shape"):
            baseline_from_history_document(broken)
        # An unexpected extra finding-level field must not be dropped either.
        broken = json.loads(json.dumps(document))
        broken["findings"][0]["resolution_criterion_extra"] = "field"
        with self.assertRaisesRegex(ReviewInputError, "invalid shape"):
            baseline_from_history_document(broken)
        # A missing finding field must not fall back to a BaselineFinding default.
        broken = json.loads(json.dumps(document))
        del broken["findings"][0]["blocking"]
        with self.assertRaisesRegex(ReviewInputError, "invalid shape"):
            baseline_from_history_document(broken)
        # Findings are only durable as a JSON array; a tuple is not the
        # persisted shape even though BaselineFinding would accept its items.
        broken = json.loads(json.dumps(document))
        broken["findings"] = tuple(broken["findings"])
        with self.assertRaisesRegex(ReviewInputError, "invalid shape"):
            baseline_from_history_document(broken)

        # Cache-key validators raise ContextLoadError for untrusted values;
        # baseline reconstruction must normalize that into the public input
        # error rather than leaking a lower-level context exception.
        broken = json.loads(json.dumps(document))
        broken["cache_key"]["stage_digest"] = "not-a-sha256"
        with self.assertRaisesRegex(ReviewInputError, "persisted baseline"):
            baseline_from_history_document(broken)

    def test_create_round_trips_and_rejects_tampering(self):
        record = SessionRecord.create(IDENTITY, now=FIXED_NOW)
        restored = SessionRecord.from_dict(record.to_dict())
        self.assertEqual(restored.generation, 0)
        self.assertEqual(restored.completed_initial_reviews, 0)
        payload = record.to_dict()
        payload["completed_initial_reviews"] = 1
        with self.assertRaisesRegex(ReviewInputError, "integrity"):
            SessionRecord.from_dict(payload)

    def test_identity_rejects_head_as_session_key(self):
        with self.assertRaisesRegex(ReviewInputError, "repository"):
            SessionIdentity("owner/repo@deadbeef", 136)

    def test_identity_rejects_gitHub_invalid_component_edges(self):
        for repository in (
            "owner/.repo",
            "owner/repo-.",
            "-owner/repo",
            f"{'o' * 40}/repo",
            f"owner/{'r' * 101}",
        ):
            with self.subTest(repository=repository):
                with self.assertRaisesRegex(ReviewInputError, "repository"):
                    SessionIdentity(repository, 136)

    def test_ttl_bound(self):
        with self.assertRaisesRegex(ReviewInputError, "ttl"):
            SessionRecord.create(IDENTITY, now=FIXED_NOW, ttl=timedelta(days=91))

    def test_schema_validation_is_reserved_for_untrusted_documents(self):
        with patch("review_sensei.session.validate_public_document") as validate:
            record = SessionRecord.create(IDENTITY, now=FIXED_NOW)
            record.evolve(now=FIXED_NOW, generation=1)
            validate.assert_not_called()

            restored = SessionRecord.from_dict(record.to_dict())
            validate.assert_called_once_with(restored.to_dict(), "session-record")

    def test_reservation_and_last_commit_ids_must_differ(self):
        record = SessionRecord.create(IDENTITY, now=FIXED_NOW).to_dict()
        record.update(
            {
                "reservation_id": "abcd1234",
                "reserved_slot": "initial",
                "last_committed_reservation_id": "abcd1234",
            }
        )
        with self.assertRaisesRegex(ReviewInputError, "must differ"):
            SessionRecord.from_dict(record)


class LocalSessionLedgerTests(SessionFixtureClockMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.temp = tempfile.TemporaryDirectory()
        self.ledger = LocalSessionLedger(Path(self.temp.name))

    def test_deleted_identity_directory_with_enrollment_witness_fails_closed(self):
        self.ledger.initialize(IDENTITY, now=FIXED_NOW)
        record_path = self.ledger._path(IDENTITY)
        record_path.unlink()
        record_path.parent.rmdir()

        loaded = self.ledger.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(loaded.status, "integrity-failed")
        with self.assertRaisesRegex(ReviewInputError, "integrity-failed"):
            prepare_session_round(
                self.ledger,
                IDENTITY,
                ReviewConvergencePolicy(mode="merge-focused"),
                reservation_id="deadbeef",
                now=FIXED_NOW,
            )

    def tearDown(self):
        self.temp.cleanup()

    def test_missing_expired_and_cas(self):
        loaded = self.ledger.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(loaded.status, "missing")
        record = self.ledger.initialize(IDENTITY, now=FIXED_NOW)
        self.assertEqual(record.generation, 0)
        reserved = self.ledger.reserve(
            IDENTITY,
            slot="initial",
            reservation_id="abcd1234",
            expected_generation=0,
            now=FIXED_NOW,
        )
        self.assertEqual(reserved.reservation_id, "abcd1234")
        again = self.ledger.reserve(
            IDENTITY,
            slot="initial",
            reservation_id="abcd1234",
            expected_generation=reserved.generation,
            now=FIXED_NOW,
        )
        self.assertEqual(again.generation, reserved.generation)
        with self.assertRaisesRegex(ReviewInputError, "conflict"):
            self.ledger.reserve(
                IDENTITY,
                slot="initial",
                reservation_id="ffff1234",
                expected_generation=0,
                now=FIXED_NOW,
            )
        committed = self.ledger.commit(
            IDENTITY,
            reservation_id="abcd1234",
            expected_generation=reserved.generation,
            now=FIXED_NOW,
        )
        self.assertEqual(committed.completed_initial_reviews, 1)
        self.assertIsNone(committed.reservation_id)
        replay = self.ledger.commit(
            IDENTITY,
            reservation_id="abcd1234",
            expected_generation=committed.generation,
            now=FIXED_NOW,
        )
        self.assertEqual(replay.completed_initial_reviews, 1)
        expired = SessionRecord.create(
            IDENTITY,
            now=FIXED_NOW - timedelta(days=31),
            ttl=timedelta(days=30),
        )
        self.ledger._write(IDENTITY, expired)
        self.assertEqual(self.ledger.load(IDENTITY, now=FIXED_NOW).status, "expired")
        with self.assertRaisesRegex(ReviewInputError, "expired"):
            self.ledger.initialize(IDENTITY, now=FIXED_NOW)
        retained = self.ledger.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(retained.status, "expired")
        self.assertEqual(
            json.loads(self.ledger._path(IDENTITY).read_text(encoding="utf-8")),
            expired.to_dict(),
        )

    def test_expired_established_history_never_reopens_an_initial_allowance(self):
        history = SessionRecordTests._history()
        expired = SessionRecord.create(
            IDENTITY,
            now=FIXED_NOW - timedelta(days=31),
            ttl=timedelta(days=30),
            completed_initial_reviews=1,
            completed_verification_rounds=5,
            failed_attempts=1,
            generation=4,
            convergence_history=history,
        )
        self.ledger._write(IDENTITY, expired)

        restarted = LocalSessionLedger(Path(self.temp.name))
        self.assertEqual(restarted.load(IDENTITY, now=FIXED_NOW).status, "expired")
        with self.assertRaisesRegex(ReviewInputError, "expired"):
            prepare_session_round(
                restarted,
                IDENTITY,
                ReviewConvergencePolicy(mode="merge-focused"),
                reservation_id="expired-history",
                now=FIXED_NOW,
            )
        retained = restarted.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(retained.status, "expired")
        self.assertEqual(
            json.loads(restarted._path(IDENTITY).read_text(encoding="utf-8")),
            expired.to_dict(),
        )

    def test_integrity_failed_does_not_initialize(self):
        record = self.ledger.initialize(IDENTITY, now=FIXED_NOW)
        path = self.ledger._path(IDENTITY)
        payload = record.to_dict()
        payload["failed_attempts"] = 3
        path.write_text(json.dumps(payload), encoding="utf-8")
        self.assertEqual(self.ledger.load(IDENTITY).status, "integrity-failed")
        with self.assertRaisesRegex(ReviewInputError, "integrity-failed"):
            self.ledger.initialize(IDENTITY, now=FIXED_NOW)

    def test_restart_loads_integrity_checked_convergence_history(self):
        history = SessionRecordTests._history()
        record = SessionRecord.create(
            IDENTITY,
            now=FIXED_NOW,
            completed_initial_reviews=1,
            convergence_history=history,
        )
        self.ledger._write(IDENTITY, record)

        restarted = LocalSessionLedger(Path(self.temp.name))
        loaded = restarted.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(loaded.status, "ok")
        self.assertIsNotNone(loaded.record)
        assert loaded.record is not None
        self.assertEqual(loaded.record.completed_initial_reviews, 1)
        self.assertEqual(
            baseline_from_history_document(
                loaded.record.convergence_history["baseline"]
            ),
            baseline_from_history_document(history["baseline"]),
        )

    def test_malformed_documents_return_integrity_failed(self):
        self.ledger.initialize(IDENTITY, now=FIXED_NOW)
        path = self.ledger._path(IDENTITY)
        path.write_text("{", encoding="utf-8")
        self.assertEqual(self.ledger.load(IDENTITY).status, "integrity-failed")
        path.write_text(json.dumps({"schema_version": "2.0"}), encoding="utf-8")
        self.assertEqual(self.ledger.load(IDENTITY).status, "integrity-failed")

    def test_local_ledger_documents_single_writer_contract(self):
        self.assertTrue(self.ledger.SINGLE_WRITER_PER_IDENTITY)
        self.assertIn("single writer", (self.ledger.__doc__ or "").lower())

    def test_repository_paths_are_injective(self):
        left = SessionIdentity("owner--repo/x", 136)
        right = SessionIdentity("owner/repo--x", 136)
        self.assertNotEqual(self.ledger._path(left), self.ledger._path(right))

    @unittest.skipUnless(os.name != "nt", "directory fsync is POSIX-only")
    def test_directory_sync_failure_preserves_replaced_record(self):
        record = SessionRecord.create(IDENTITY, now=FIXED_NOW)
        with patch(
            "review_sensei.session.os.fsync",
            side_effect=[None, OSError("directory sync failed")],
        ):
            with self.assertRaisesRegex(ReviewInputError, "directory sync failed"):
                self.ledger._write(IDENTITY, record)
        self.assertEqual(self.ledger.load(IDENTITY).status, "ok")

    def test_invalid_ledger_path_is_sanitized(self):
        with self.assertRaisesRegex(ReviewInputError, "path is invalid"):
            resolve_local_session_ledger("bad\x00path")

    def test_ledger_path_expands_home_and_environment(self):
        with tempfile.TemporaryDirectory() as raw:
            with patch.dict(
                os.environ,
                {
                    "HOME": raw,
                    "USERPROFILE": raw,
                    "RS_LEDGER_DIR": raw,
                },
            ):
                self.assertEqual(
                    resolve_local_session_ledger("~/ledger").root,
                    (Path(raw) / "ledger").resolve(),
                )
                self.assertEqual(
                    resolve_local_session_ledger("$RS_LEDGER_DIR/ledger").root,
                    (Path(raw) / "ledger").resolve(),
                )

    def test_ledger_path_can_be_contained_by_a_trusted_root(self):
        with tempfile.TemporaryDirectory() as trusted_raw:
            trusted = Path(trusted_raw)
            ledger = resolve_local_session_ledger(
                trusted / "ledger", trusted_root=trusted
            )
            self.assertEqual(ledger.root, (trusted / "ledger").resolve())
            with self.assertRaisesRegex(ReviewInputError, "outside the trusted root"):
                resolve_local_session_ledger(
                    trusted.parent / "escape", trusted_root=trusted
                )

    def test_trusted_root_expands_home_and_environment(self):
        with tempfile.TemporaryDirectory() as raw:
            with patch.dict(
                os.environ,
                {
                    "HOME": raw,
                    "USERPROFILE": raw,
                    "RS_TRUSTED_ROOT": raw,
                },
            ):
                ledger = resolve_local_session_ledger(
                    "~/ledger", trusted_root="$RS_TRUSTED_ROOT"
                )
                self.assertEqual(ledger.root, (Path(raw) / "ledger").resolve())

    def test_largest_storable_record_still_loads(self):
        # The constructor bound (MAX_SESSION_RECORD_BYTES) is now enforced on
        # every load, so the largest record the bounds still allow has to keep
        # loading: a record that was storable before the check must not be
        # stranded by it. Four maximal dispositions and four retained
        # continuation grants supply the non-envelope bulk (session.py measures
        # that combination at 5704 bytes) and the convergence envelope fills
        # the rest up to the bound its own projection caps.
        dispositions = tuple(
            {
                "fingerprint": f"{index:016x}" + "0" * 48,
                "action": "defer",
                "reason": f"reason {index} " + "r" * 500,
                "actor": "maintainer",
                "head_sha": None,
                "expires_at": None,
            }
            for index in range(4)
        )
        grants = tuple(
            {
                "command_id": f"comment-{index}",
                "actor": "alice",
                "head_sha": f"{index + 1:040x}",
                "policy_digest": "b" * 64,
                "issued_at": "2026-09-19T12:00:00Z",
                "expires_at": "2026-09-19T13:30:00Z",
                "consumed_reservation_id": None,
                "consumed_generation": None,
            }
            for index in range(MAX_STORED_CONTINUATION_GRANTS)
        )
        baseline = ReviewBaseline(
            cache_key=ReviewContextCacheKey(
                repository="owner/repo",
                pull_request=136,
                base_sha="a" * 40,
                head_sha="b" * 40,
                engine="ollama",
                model="test",
                profile="default",
                stage_digest="c" * 64,
                context_digest="d" * 64,
                learning_digest="e" * 64,
            ),
            policy_digest="f" * 64,
            complete=True,
            coverage_complete=True,
            reviewed_paths=(),
        )
        record = None
        paths: list[str] = []
        for index in range(MAX_CACHE_METADATA_ITEMS):
            paths.append(f"src/example_{index:03d}.py")
            candidate = ReviewBaseline(
                cache_key=baseline.cache_key,
                policy_digest=baseline.policy_digest,
                complete=True,
                coverage_complete=True,
                reviewed_paths=tuple(paths),
            )
            try:
                candidate_record = SessionRecord.create(
                    IDENTITY,
                    now=FIXED_NOW,
                    dispositions=dispositions,
                    continuation_grants=grants,
                    convergence_history={
                        "state": "completed",
                        "baseline": baseline_history_document(candidate),
                        "progress": [{"event": "completed", "generation": 1}],
                        "provenance": {"ledger_digest": "0" * 64},
                    },
                )
            except ReviewInputError:
                # One of the two component bounds refused; the previous
                # candidate is the largest storable record.
                break
            record = candidate_record
        assert record is not None
        size = len(
            json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
        )
        self.assertLessEqual(size, MAX_SESSION_RECORD_BYTES)
        # The history component can bind before the larger record wrapper.
        self.assertGreater(size, 0)
        self.assertEqual(
            len(
                baseline_from_history_document(
                    record.convergence_history["baseline"]
                ).reviewed_paths
            ),
            len(paths),
        )

        self.ledger._write(IDENTITY, record)
        restarted = LocalSessionLedger(Path(self.temp.name))
        loaded = restarted.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(loaded.status, "ok")
        self.assertIsNotNone(loaded.record)
        assert loaded.record is not None
        self.assertEqual(loaded.record.record_sha256, record.record_sha256)
        self.assertEqual(loaded.record.convergence_history, record.convergence_history)
        self.assertEqual(loaded.record.dispositions, record.dispositions)

    def test_initialize_uses_exclusive_create_for_a_stale_missing_read(self):
        first = self.ledger.initialize(IDENTITY, now=FIXED_NOW)
        del first
        second = LocalSessionLedger(Path(self.temp.name))
        with patch.object(
            second, "load", return_value=SessionLoadResult(status="missing")
        ):
            with self.assertRaisesRegex(ReviewInputError, "concurrent initialization"):
                second.initialize(IDENTITY, now=FIXED_NOW)

    def test_enrollment_witness_rejects_a_symlinked_directory(self):
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        (Path(self.temp.name) / ".enrollments").symlink_to(outside)
        # A symlinked witness directory fails closed and never becomes a write
        # target outside the operator-supplied ledger root.
        self.assertEqual(
            self.ledger.load(IDENTITY, now=FIXED_NOW).status, "integrity-failed"
        )
        with self.assertRaisesRegex(ReviewInputError, "integrity-failed"):
            self.ledger.initialize(IDENTITY, now=FIXED_NOW)
        self.assertEqual(list(outside.iterdir()), [])

    def test_enrollment_witness_rejects_a_symlinked_file(self):
        witness_dir = Path(self.temp.name) / ".enrollments"
        witness_dir.mkdir()
        target = Path(self.temp.name) / "target"
        target.write_text("not a witness\n", encoding="utf-8")
        self.ledger._enrollment_path(IDENTITY).symlink_to(target)
        self.assertEqual(
            self.ledger.load(IDENTITY, now=FIXED_NOW).status, "integrity-failed"
        )
        with self.assertRaisesRegex(ReviewInputError, "integrity-failed"):
            self.ledger.initialize(IDENTITY, now=FIXED_NOW)
        self.assertEqual(target.read_text(encoding="utf-8"), "not a witness\n")

    def test_reenroll_retires_an_expired_session_and_enrolls_a_fresh_one(self):
        self.ledger.initialize(IDENTITY, now=FIXED_NOW - timedelta(days=31))
        self.assertEqual(self.ledger.load(IDENTITY, now=FIXED_NOW).status, "expired")
        record = self.ledger.reenroll(IDENTITY, now=FIXED_NOW)
        self.assertEqual(record.generation, 0)
        self.assertEqual(record.completed_initial_reviews, 0)
        loaded = self.ledger.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(loaded.status, "ok")
        self.assertIsNotNone(loaded.record)
        # The fresh session round-trips through a new process with the witness
        # and record consistent again.
        restarted = LocalSessionLedger(Path(self.temp.name))
        self.assertEqual(restarted.load(IDENTITY, now=FIXED_NOW).status, "ok")

    def test_reenroll_recovers_a_witness_only_session(self):
        # The record was deleted after enrollment: the witness is the only
        # durable evidence, and an explicit maintainer recovery re-establishes
        # the session instead of leaving the identity wedged.
        self.ledger._create_enrollment_witness(IDENTITY)
        self.assertEqual(
            self.ledger.load(IDENTITY, now=FIXED_NOW).status, "integrity-failed"
        )
        record = self.ledger.reenroll(IDENTITY, now=FIXED_NOW)
        self.assertEqual(record.generation, 0)
        self.assertEqual(self.ledger.load(IDENTITY, now=FIXED_NOW).status, "ok")
        restarted = LocalSessionLedger(Path(self.temp.name))
        self.assertEqual(restarted.load(IDENTITY, now=FIXED_NOW).status, "ok")

    def test_reenroll_refuses_every_other_load_status(self):
        # No witness and no record: nothing to recover, so the ordinary
        # enrollment path stays the only way to create a session.
        with self.assertRaisesRegex(
            ReviewInputError, "only an expired or witness-only session"
        ):
            self.ledger.reenroll(IDENTITY, now=FIXED_NOW)
        # A live session is never reset by recovery.
        self.ledger.initialize(IDENTITY, now=FIXED_NOW)
        with self.assertRaisesRegex(
            ReviewInputError, "only an expired or witness-only session"
        ):
            self.ledger.reenroll(IDENTITY, now=FIXED_NOW)

    def test_initialize_reports_a_witness_race_without_a_record(self):
        # Run A wins the enrollment witness but has not yet written its
        # record. Run B loses the exclusive create and must fail closed with
        # the actual on-disk state instead of claiming a finished session.
        self.ledger._create_enrollment_witness(IDENTITY)
        self.assertFalse(self.ledger._path(IDENTITY).exists())
        second = LocalSessionLedger(Path(self.temp.name))
        with patch.object(
            second, "load", return_value=SessionLoadResult(status="missing")
        ):
            with self.assertRaisesRegex(
                ReviewInputError,
                "witness already exists without a session record",
            ):
                second.initialize(IDENTITY, now=FIXED_NOW)

    def test_legacy_short_expiry_is_floored(self):
        legacy = {
            "schema_version": "0.1",
            "repository": IDENTITY.repository,
            "pull_request_number": IDENTITY.pull_request,
            "repository_id": IDENTITY.repository_id,
            "created_at": FIXED_NOW.isoformat().replace("+00:00", "Z"),
            "expires_at": (FIXED_NOW + timedelta(seconds=1))
            .isoformat()
            .replace("+00:00", "Z"),
        }
        path = self.ledger._path(IDENTITY)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(legacy), encoding="utf-8")
        loaded = self.ledger.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(loaded.status, "migrated")
        self.assertGreaterEqual(
            datetime.fromisoformat(loaded.record.expires_at.replace("Z", "+00:00")),
            FIXED_NOW + MIN_SESSION_TTL,
        )

    def test_legacy_missing_created_at_fails_closed(self):
        legacy = {
            "schema_version": "0.1",
            "repository": IDENTITY.repository,
            "pull_request_number": IDENTITY.pull_request,
        }
        path = self.ledger._path(IDENTITY)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(legacy), encoding="utf-8")
        self.assertEqual(
            self.ledger.load(IDENTITY, now=FIXED_NOW).status, "integrity-failed"
        )

    def test_legacy_v01_migrates_counters(self):
        created = SessionRecord.create(
            IDENTITY, now=FIXED_NOW, completed_initial_reviews=1
        )
        legacy = {
            "schema_version": "0.1",
            "repository": IDENTITY.repository,
            "pull_request_number": IDENTITY.pull_request,
            "repository_id": IDENTITY.repository_id,
            "completed_initial_reviews": 1,
            "completed_verification_rounds": 0,
            "failed_attempts": 0,
            "generation": 0,
            "created_at": created.created_at,
            "updated_at": (FIXED_NOW + timedelta(hours=1))
            .isoformat()
            .replace("+00:00", "Z"),
        }
        migrated = migrate_session_document(legacy)
        self.assertEqual(migrated["pull_request"], 136)
        path = self.ledger._path(IDENTITY)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(legacy), encoding="utf-8")
        loaded = self.ledger.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(loaded.status, "migrated")
        self.assertEqual(loaded.record.completed_initial_reviews, 1)
        self.assertEqual(
            loaded.record.updated_at,
            (FIXED_NOW + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        )
        self.assertEqual(loaded.record.expires_at, created.expires_at)

    def test_legacy_v01_clamps_overlong_expiry(self):
        legacy = {
            "schema_version": "0.1",
            "repository": IDENTITY.repository,
            "pull_request_number": IDENTITY.pull_request,
            "repository_id": IDENTITY.repository_id,
            "created_at": FIXED_NOW.isoformat().replace("+00:00", "Z"),
            "expires_at": (FIXED_NOW + timedelta(days=120))
            .isoformat()
            .replace("+00:00", "Z"),
        }
        path = self.ledger._path(IDENTITY)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(legacy), encoding="utf-8")
        loaded = self.ledger.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(loaded.status, "migrated")
        expected_expiry = (
            (FIXED_NOW + MAX_SESSION_TTL).isoformat().replace("+00:00", "Z")
        )
        self.assertEqual(loaded.record.expires_at, expected_expiry)


class RoundPersistenceTests(unittest.TestCase):
    def test_operator_mode_reserves_and_commits_without_refusing(self):
        ledger = InMemorySessionLedger()
        policy = ReviewConvergencePolicy(mode="merge-focused")
        reservation = session_reservation_id(
            repository=IDENTITY.repository,
            pull_request=IDENTITY.pull_request,
            head_sha="a" * 40,
            kind="publish",
        )
        prepared = prepare_session_round(
            ledger, IDENTITY, policy, reservation_id=reservation, now=FIXED_NOW
        )
        self.assertTrue(prepared.decision.admit)
        self.assertEqual(prepared.decision.round_kind, "initial")
        self.assertIsNotNone(prepared.reservation_id)
        complete_session_round(
            ledger, IDENTITY, prepared, published=True, now=FIXED_NOW
        )
        loaded = ledger.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(loaded.record.completed_initial_reviews, 1)

    def test_legacy_does_not_count(self):
        ledger = InMemorySessionLedger()
        prepared = prepare_session_round(
            ledger,
            IDENTITY,
            ReviewConvergencePolicy(mode="legacy"),
            reservation_id="abcd1234",
            now=FIXED_NOW,
        )
        self.assertIsNone(prepared.reservation_id)
        complete_session_round(
            ledger, IDENTITY, prepared, published=True, now=FIXED_NOW
        )
        loaded = ledger.load(IDENTITY, now=FIXED_NOW)
        self.assertEqual(loaded.record.completed_initial_reviews, 0)

    def test_failed_publish_aborts_reservation(self):
        ledger = InMemorySessionLedger()
        policy = ReviewConvergencePolicy(mode="strict")
        prepared = prepare_session_round(
            ledger, IDENTITY, policy, reservation_id="abcd1234", now=FIXED_NOW
        )
        complete_session_round(
            ledger, IDENTITY, prepared, published=False, now=FIXED_NOW
        )
        loaded = ledger.load(IDENTITY, now=FIXED_NOW)
        self.assertIsNone(loaded.record.reservation_id)
        self.assertEqual(loaded.record.completed_initial_reviews, 0)

    def test_commit_rejects_unknown_counter_increments(self):
        ledger = InMemorySessionLedger()
        prepared = prepare_session_round(
            ledger,
            IDENTITY,
            ReviewConvergencePolicy(mode="strict"),
            reservation_id="abcd1234",
            now=FIXED_NOW,
        )
        with patch(
            "review_sensei.session._apply_slot",
            return_value={"unexpected_counter": 1},
        ):
            with self.assertRaisesRegex(ReviewInputError, "increment is unsupported"):
                ledger.commit(
                    IDENTITY,
                    reservation_id="abcd1234",
                    expected_generation=prepared.record.generation,
                    now=FIXED_NOW,
                )

    def test_complete_session_round_is_idempotent_after_commit_and_abort(self):
        commit_ledger = InMemorySessionLedger()
        commit_prepared = prepare_session_round(
            commit_ledger,
            IDENTITY,
            ReviewConvergencePolicy(mode="merge-focused"),
            reservation_id="abcd1234",
            now=FIXED_NOW,
        )
        committed = complete_session_round(
            commit_ledger, IDENTITY, commit_prepared, published=True, now=FIXED_NOW
        )
        replayed_commit = complete_session_round(
            commit_ledger, IDENTITY, commit_prepared, published=True, now=FIXED_NOW
        )
        self.assertEqual(replayed_commit, committed)
        self.assertEqual(replayed_commit.completed_initial_reviews, 1)
        with self.assertRaisesRegex(ReviewInputError, "outcome conflicts"):
            complete_session_round(
                commit_ledger,
                IDENTITY,
                commit_prepared,
                published=False,
                now=FIXED_NOW,
            )
        same_attempt = prepare_session_round(
            commit_ledger,
            IDENTITY,
            ReviewConvergencePolicy(mode="merge-focused"),
            reservation_id="abcd1234",
            now=FIXED_NOW,
        )
        self.assertIsNone(same_attempt.reservation_id)
        self.assertEqual(same_attempt.record.completed_initial_reviews, 1)

        abort_ledger = InMemorySessionLedger()
        abort_prepared = prepare_session_round(
            abort_ledger,
            IDENTITY,
            ReviewConvergencePolicy(mode="strict"),
            reservation_id="ffff1234",
            now=FIXED_NOW,
        )
        aborted = complete_session_round(
            abort_ledger, IDENTITY, abort_prepared, published=False, now=FIXED_NOW
        )
        replayed_abort = complete_session_round(
            abort_ledger, IDENTITY, abort_prepared, published=False, now=FIXED_NOW
        )
        self.assertEqual(replayed_abort, aborted)
        self.assertEqual(replayed_abort.completed_initial_reviews, 0)
        self.assertEqual(
            abort_ledger.abort(
                IDENTITY,
                reservation_id="ffff1234",
                expected_generation=abort_prepared.record.generation,
                now=FIXED_NOW,
            ),
            aborted,
        )

        held_ledger = InMemorySessionLedger()
        held_prepared = prepare_session_round(
            held_ledger,
            IDENTITY,
            ReviewConvergencePolicy(mode="strict"),
            reservation_id="aaaa1234",
            now=FIXED_NOW,
        )
        released = held_ledger.abort(
            IDENTITY,
            reservation_id="aaaa1234",
            expected_generation=held_prepared.record.generation,
            now=FIXED_NOW,
        )
        competing = held_ledger.reserve(
            IDENTITY,
            slot="initial",
            reservation_id="bbbb1234",
            expected_generation=released.generation,
            now=FIXED_NOW,
        )
        with self.assertRaisesRegex(ReviewInputError, "reservation does not match"):
            held_ledger.abort(
                IDENTITY,
                reservation_id="aaaa1234",
                expected_generation=competing.generation,
                now=FIXED_NOW,
            )

    def test_complete_session_round_rejects_a_competing_writer(self):
        ledger = InMemorySessionLedger()
        prepared = prepare_session_round(
            ledger,
            IDENTITY,
            ReviewConvergencePolicy(mode="merge-focused"),
            reservation_id="abcd1234",
            now=FIXED_NOW,
        )
        aborted = ledger.abort(
            IDENTITY,
            reservation_id="abcd1234",
            expected_generation=prepared.record.generation,
            now=FIXED_NOW,
        )
        competing = ledger.reserve(
            IDENTITY,
            slot="initial",
            reservation_id="ffff1234",
            expected_generation=aborted.generation,
            now=FIXED_NOW,
        )
        ledger.commit(
            IDENTITY,
            reservation_id="ffff1234",
            expected_generation=competing.generation,
            now=FIXED_NOW,
        )
        with self.assertRaisesRegex(ReviewInputError, "generation conflict"):
            complete_session_round(
                ledger, IDENTITY, prepared, published=True, now=FIXED_NOW
            )


class AdmissionContextDocumentTests(unittest.TestCase):
    """The trusted F3 admission artifact handed from analysis to publication."""

    def _cache_key(self, head_sha: str = "b" * 40) -> ReviewContextCacheKey:
        return ReviewContextCacheKey(
            repository=IDENTITY.repository,
            pull_request=IDENTITY.pull_request,
            base_sha="a" * 40,
            head_sha=head_sha,
            engine="fixture",
            model="fixture-model",
            profile="default",
            stage_digest="c" * 64,
            context_digest="d" * 64,
            learning_digest="e" * 64,
        )

    def _baseline(self) -> ReviewBaseline:
        return ReviewBaseline(
            cache_key=self._cache_key(),
            policy_digest="f" * 64,
            complete=True,
            coverage_complete=True,
        )

    def test_round_trips_a_baseline_and_current_key(self):
        baseline = self._baseline()
        current_key = self._cache_key(head_sha="c" * 40)
        document = admission_context_document(baseline, current_key)
        self.assertEqual(set(document), {"baseline", "current_key"})
        # The baseline half must be exactly the durable document, so a
        # publication-boundary reconstruction can never diverge from the one
        # the ledger itself persists.
        self.assertEqual(document["baseline"], baseline_history_document(baseline))
        restored_baseline, restored_key = admission_context_from_document(
            json.loads(json.dumps(document))
        )
        self.assertEqual(restored_baseline, baseline)
        self.assertEqual(restored_key, current_key)

    def test_round_trips_an_initial_round_without_a_baseline(self):
        current_key = self._cache_key()
        document = admission_context_document(None, current_key)
        self.assertIsNone(document["baseline"])
        restored_baseline, restored_key = admission_context_from_document(
            json.loads(json.dumps(document))
        )
        self.assertIsNone(restored_baseline)
        self.assertEqual(restored_key, current_key)

    def test_rejects_unclosed_shapes(self):
        document = admission_context_document(None, self._cache_key())
        with self.assertRaisesRegex(ReviewInputError, "admission context"):
            admission_context_from_document([])
        # An extra top-level field must not be silently dropped.
        broken = json.loads(json.dumps(document))
        broken["baseline_current_key"] = "field"
        with self.assertRaisesRegex(ReviewInputError, "admission context"):
            admission_context_from_document(broken)
        # A missing admission input must not be defaulted to a null baseline.
        broken = json.loads(json.dumps(document))
        del broken["baseline"]
        with self.assertRaisesRegex(ReviewInputError, "admission context"):
            admission_context_from_document(broken)
        # The cache key is the F3 identity, so its closed shape is enforced
        # by the same validator that reads a persisted baseline.
        broken = json.loads(json.dumps(document))
        broken["current_key"]["head_sha_extra"] = "0" * 40
        with self.assertRaisesRegex(ReviewInputError, "invalid shape"):
            admission_context_from_document(broken)
        broken = json.loads(json.dumps(document))
        del broken["current_key"]["stage_digest"]
        with self.assertRaisesRegex(ReviewInputError, "invalid shape"):
            admission_context_from_document(broken)
        # A nested baseline document is reconstructed with the durable
        # validator, so an unclosed baseline fails here rather than reaching
        # the convergence classifier.
        broken = json.loads(
            json.dumps(admission_context_document(self._baseline(), self._cache_key()))
        )
        del broken["baseline"]["cache_key"]["model"]
        with self.assertRaisesRegex(ReviewInputError, "persisted baseline"):
            admission_context_from_document(broken)
