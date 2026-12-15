"""Tests for bounded original recovery-context retention and fresh-process handoff (G17)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from review_sensei.api_work import (
    ACCOUNTING_VERSION,
    LEGACY_ACCOUNTING_VERSION,
    PARTITIONED_ACTION_ACCOUNTING_VERSION,
)
from review_sensei.errors import ReviewInputError
from review_sensei.recovery_context import (
    MAX_DECODED_RESULT_BYTES,
    MAX_RECOVERY_ANCESTOR_DEPTH,
    MAX_RECOVERY_HANDOFF_FILES,
    MAX_RECOVERY_RESULT_PARTS,
    MAX_SESSION_COMMENT_BYTES,
    MAX_SESSION_RECORD_BYTES,
    MAX_SESSION_ROOT_BYTES,
    RECOVERY_CONTEXT_SCHEMA_VERSION,
    OriginalRecoveryContextBundle,
    RecoveryContextStore,
    classify_recovery_input_origins,
    ensure_not_observation_only_evidence,
    price_recovery_context_admission,
    resolve_recovery_context_store,
)

BASE = "a" * 40
HEAD = "b" * 40
POLICY_COMMIT = "e" * 40
HANDOFF_KEY = b"k" * 32


def _sample_bundle(**overrides: object) -> OriginalRecoveryContextBundle:
    defaults: dict[str, object] = {
        "repository": "octo/repo",
        "repository_id": 1,
        "pull_request": 1,
        "base_ref": "main",
        "base_sha": BASE,
        "head_sha": HEAD,
        "policy_commit": POLICY_COMMIT,
        "transaction_id": "1" * 64,
        "generation": 1,
        "reservation_id": "resv:publish:01",
        "accepted_result_sha256": "2" * 64,
        "configuration_digest": "3" * 64,
        "evidence_digest": "4" * 64,
        "convergence_policy_digest": "5" * 64,
        "work_policy_digest": "6" * 64,
        "decision_policy_digest": "7" * 64,
        "provider_identity": "ollama:qwen3.5:4b",
        "selected_context_digest": "8" * 64,
        "learnings_digest": "9" * 64,
        "baseline_digest": None,
        "diff_sha256": "a" * 64,
        "placement_mode": "complete",
        "accounting_version": ACCOUNTING_VERSION,
        "producer": "local-cli",
        "run_id": 101,
        "attempt": 1,
        "reconstructible_from_defaults": True,
        "runtime_only_fields": (),
        "authority": False,
    }
    defaults.update(overrides)
    return OriginalRecoveryContextBundle(**defaults)  # type: ignore[arg-type]


class OriginalRecoveryContextBundleTests(unittest.TestCase):
    def test_census_round_trip_and_strict_sanitization(self) -> None:
        bundle = _sample_bundle(baseline_digest="b" * 64)
        payload = bundle.to_dict()
        self.assertEqual(payload["schema_version"], RECOVERY_CONTEXT_SCHEMA_VERSION)
        self.assertIs(payload["contains_raw_diff_or_prompt"], False)
        self.assertIs(payload["authority"], False)
        self.assertEqual(len(bundle.bundle_sha256), 64)
        restored = OriginalRecoveryContextBundle.from_dict(payload)
        self.assertEqual(restored, bundle)

        tampered = dict(payload)
        tampered["bundle_sha256"] = "f" * 64
        with self.assertRaisesRegex(
            ReviewInputError, "tampered_authentication_or_digest"
        ):
            OriginalRecoveryContextBundle.from_dict(tampered)

        with self.assertRaisesRegex(ReviewInputError, "authority"):
            _sample_bundle(authority=True)

        with self.assertRaisesRegex(ReviewInputError, "secret-like"):
            _sample_bundle(provider_identity="ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

        with self.assertRaisesRegex(ReviewInputError, "placement_mode"):
            _sample_bundle(placement_mode="invalid")

        with self.assertRaisesRegex(ReviewInputError, "attempt"):
            _sample_bundle(attempt=3)

        for bad_dict in (
            "not-a-dict",
            {k: v for k, v in payload.items() if k != "diff_sha256"},
            {**payload, "unexpected": 1},
            {**payload, "schema_version": "wrong"},
            {**payload, "contains_raw_diff_or_prompt": True},
            {**payload, "runtime_only_fields": "not-a-list"},
        ):
            with self.assertRaises(ReviewInputError):
                OriginalRecoveryContextBundle.from_dict(bad_dict)

    def test_reconstructible_defaults_separated_from_runtime_only_inputs(self) -> None:
        reconstructible, fields = classify_recovery_input_origins()
        self.assertTrue(reconstructible)
        self.assertEqual(fields, ())

        reconstructible, fields = classify_recovery_input_origins(
            has_stage_provider_routing=True,
            has_overwritten_verification_baseline=True,
        )
        self.assertFalse(reconstructible)
        self.assertEqual(
            fields,
            ("overwritten_verification_baseline", "stage_provider_routing"),
        )
        bundle = _sample_bundle(
            reconstructible_from_defaults=reconstructible,
            runtime_only_fields=fields,
        )
        self.assertFalse(bundle.reconstructible_from_defaults)
        self.assertEqual(bundle.runtime_only_fields, fields)

        with self.assertRaisesRegex(ReviewInputError, "reconstructible_from_defaults"):
            _sample_bundle(
                reconstructible_from_defaults=True,
                runtime_only_fields=("cli_overrides",),
            )
        with self.assertRaisesRegex(ReviewInputError, "duplicates"):
            _sample_bundle(
                reconstructible_from_defaults=False,
                runtime_only_fields=("cli_overrides", "cli_overrides"),
            )
        with self.assertRaisesRegex(ReviewInputError, "unknown runtime_only_fields"):
            _sample_bundle(
                reconstructible_from_defaults=False,
                runtime_only_fields=("unknown_flag",),
            )

    def test_v1_v2_preserved_and_v3_plus_observation_only_refused(self) -> None:
        for version in (LEGACY_ACCOUNTING_VERSION, ACCOUNTING_VERSION):
            bundle = _sample_bundle(accounting_version=version)
            self.assertEqual(bundle.accounting_version, version)

        with self.assertRaisesRegex(ReviewInputError, "unsupported_v3_writer"):
            _sample_bundle(accounting_version=PARTITIONED_ACTION_ACCOUNTING_VERSION)

        with self.assertRaisesRegex(ReviewInputError, "unsupported accounting_version"):
            _sample_bundle(accounting_version="caller-requests-v99")

        ancestry_observation = SimpleNamespace(anchor_document={}, ancestors=())
        with self.assertRaisesRegex(ReviewInputError, "observation_only_not_authority"):
            ensure_not_observation_only_evidence(ancestry_observation)

        action_result_doc = {
            "schema_version": "caller-action-result-v1",
            "accounting_version": ACCOUNTING_VERSION,
        }
        with self.assertRaisesRegex(ReviewInputError, "observation_only_not_authority"):
            OriginalRecoveryContextBundle.from_dict(action_result_doc)

        v3_action_doc = {
            "schema_version": "caller-action-result-v1",
            "accounting_version": PARTITIONED_ACTION_ACCOUNTING_VERSION,
        }
        with self.assertRaisesRegex(ReviewInputError, "observation_only_not_authority"):
            OriginalRecoveryContextBundle.from_dict(v3_action_doc)

        v3_writer_doc = {
            "accounting_version": PARTITIONED_ACTION_ACCOUNTING_VERSION,
        }
        ensure_not_observation_only_evidence(
            v3_writer_doc, check_writer_enrollment=False
        )
        with self.assertRaisesRegex(ReviewInputError, "unsupported_v3_writer"):
            OriginalRecoveryContextBundle.from_dict(v3_writer_doc)


class PreEffectBudgetAndHandoffStoreTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "private recovery storage requires POSIX")
    def test_selected_handoff_requires_private_regular_file_before_read(self):
        bundle = _sample_bundle()
        with tempfile.TemporaryDirectory() as directory:
            store = RecoveryContextStore(Path(directory) / "handoff", key=HANDOFF_KEY)
            path = store.save(bundle)
            arguments = dict(
                expected_repository=bundle.repository,
                expected_pull_request=bundle.pull_request,
                expected_base_sha=bundle.base_sha,
                expected_head_sha=bundle.head_sha,
                expected_policy_commit=bundle.policy_commit,
                expected_result_sha256=bundle.accepted_result_sha256,
            )
            original = path.read_bytes()
            path.chmod(0o644)
            refused = store.load_for_fresh_process(bundle.transaction_id, **arguments)
            self.assertFalse(refused.admitted)
            self.assertEqual(refused.refusal_code, "tampered_authentication_or_digest")
            self.assertIn("non_private_handoff_rejected", refused.missing_or_invalid)
            self.assertEqual(path.read_bytes(), original)
            path.chmod(0o600)
            self.assertTrue(
                store.load_for_fresh_process(
                    bundle.transaction_id, **arguments
                ).admitted
            )
            opened = path.stat()
            with (
                patch(
                    "review_sensei.recovery_context.os.fstat",
                    return_value=SimpleNamespace(
                        st_mode=opened.st_mode,
                        st_uid=os.getuid() + 1,
                    ),
                ),
                patch(
                    "review_sensei.recovery_context.os.fdopen",
                    side_effect=AssertionError("must not read foreign-owned handoff"),
                ),
            ):
                refused = store.load_for_fresh_process(
                    bundle.transaction_id, **arguments
                )
                self.assertFalse(refused.admitted)
                self.assertIn(
                    "non_private_handoff_rejected", refused.missing_or_invalid
                )
            path.unlink()
            os.mkfifo(path, 0o600)
            refused = store.load_for_fresh_process(bundle.transaction_id, **arguments)
            self.assertFalse(refused.admitted)
            self.assertIn("non_private_handoff_rejected", refused.missing_or_invalid)

    @unittest.skipUnless(os.name == "posix", "private recovery storage requires POSIX")
    def test_private_key_open_refuses_final_component_swap_without_reading(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / "private.key"
            key.write_bytes(HANDOFF_KEY)
            key.chmod(0o600)
            other = root / "other.key"
            other.write_bytes(b"x" * 32)
            other.chmod(0o600)
            original_open = os.open

            def swapped(path, flags, *args, **kwargs):
                if Path(path) == key:
                    key.unlink()
                    key.symlink_to(other)
                return original_open(path, flags, *args, **kwargs)

            with (
                patch("review_sensei.recovery_context.os.open", swapped),
                patch(
                    "review_sensei.recovery_context.os.fdopen",
                    side_effect=AssertionError("must not read swapped key"),
                ),
            ):
                with self.assertRaisesRegex(
                    ReviewInputError, "key file is unavailable"
                ):
                    resolve_recovery_context_store(
                        root / "handoff", key, artifacts_policy="diagnostics"
                    )
            self.assertFalse((root / "handoff").exists())

    def test_cycle_depth_storage_and_request_budget_refusals_before_effects(
        self,
    ) -> None:
        bundle = _sample_bundle()
        ok = price_recovery_context_admission(
            bundle,
            current_run_id=200,
            current_root_sha256="a" * 64,
            ancestor_record_sha256s=("b" * 64, "c" * 64),
            ancestor_run_ids=(199, 198),
            already_consumed_requests=100,
            unknown_usage_requests=20,
            active_reserved_requests=10,
            original_api_limit=512,
        )
        self.assertTrue(ok.admitted)
        assert ok.pricing is not None
        self.assertTrue(ok.pricing.fits())
        self.assertGreater(ok.pricing.remaining_headroom_requests, 0)
        self.assertEqual(ok.recovery.action, "replay_retained_result")
        self.assertFalse(ok.recovery.requires_fresh_inference)

        hash_cycle = price_recovery_context_admission(
            bundle,
            current_run_id=200,
            current_root_sha256="a" * 64,
            ancestor_record_sha256s=("b" * 64, "a" * 64),
        )
        self.assertFalse(hash_cycle.admitted)
        self.assertEqual(hash_cycle.refusal_code, "circular_ancestor_evidence")

        run_cycle = price_recovery_context_admission(
            bundle,
            current_run_id=200,
            ancestor_run_ids=(199, 200),
        )
        self.assertFalse(run_cycle.admitted)
        self.assertEqual(run_cycle.refusal_code, "circular_ancestor_evidence")

        too_deep = price_recovery_context_admission(
            bundle,
            current_run_id=200,
            ancestor_run_ids=tuple(range(1, MAX_RECOVERY_ANCESTOR_DEPTH + 2)),
        )
        self.assertFalse(too_deep.admitted)
        self.assertEqual(too_deep.refusal_code, "ancestor_depth_exceeded")

        self.assertEqual(MAX_SESSION_RECORD_BYTES, 32_768)
        self.assertEqual(MAX_SESSION_ROOT_BYTES, MAX_SESSION_RECORD_BYTES)
        self.assertEqual(MAX_SESSION_COMMENT_BYTES, 65_536)

        comment_boundary_admitted = price_recovery_context_admission(
            bundle,
            current_run_id=200,
            current_root_bytes=MAX_SESSION_RECORD_BYTES,
            intermediate_root_bytes=MAX_SESSION_RECORD_BYTES,
            current_comment_bytes=MAX_SESSION_COMMENT_BYTES,
        )
        self.assertTrue(comment_boundary_admitted.admitted)

        for kwargs in (
            {"result_part_count": MAX_RECOVERY_RESULT_PARTS + 1},
            {"current_root_bytes": MAX_SESSION_RECORD_BYTES + 1},
            {"intermediate_root_bytes": MAX_SESSION_RECORD_BYTES + 1},
            {"current_comment_bytes": MAX_SESSION_COMMENT_BYTES + 1},
            {"total_decoded_bytes": MAX_DECODED_RESULT_BYTES + 1},
        ):
            exceeded = price_recovery_context_admission(
                bundle, current_run_id=200, **kwargs
            )
            self.assertFalse(exceeded.admitted)
            self.assertEqual(exceeded.refusal_code, "root_capacity_exceeded")
            assert exceeded.pricing is not None
            self.assertFalse(exceeded.pricing.fits())

        exhausted = price_recovery_context_admission(
            bundle,
            current_run_id=200,
            already_consumed_requests=490,
            unknown_usage_requests=10,
            active_reserved_requests=5,
            original_api_limit=512,
        )
        self.assertFalse(exhausted.admitted)
        self.assertEqual(exhausted.refusal_code, "budget_exhausted_before_effect")
        self.assertEqual(
            exhausted.recovery.action, "reconcile_owned_readback_then_hold_or_dispose"
        )

    @unittest.skipUnless(os.name == "posix", "private recovery storage requires POSIX")
    def test_handoff_store_authenticates_and_refuses_tampering_truncation_expiry(
        self,
    ) -> None:
        now = datetime(2026, 11, 11, 4, 0, tzinfo=timezone.utc)
        clock = [now]
        with tempfile.TemporaryDirectory() as directory:
            handoff_dir = Path(directory) / "handoff"
            store = RecoveryContextStore(
                handoff_dir,
                key=HANDOFF_KEY,
                ttl_seconds=600,
                now=lambda: clock[0],
            )
            bundle = _sample_bundle(baseline_digest="c" * 64)

            absent = store.load_for_fresh_process(
                bundle.transaction_id,
                expected_repository=bundle.repository,
                expected_pull_request=bundle.pull_request,
                expected_base_sha=bundle.base_sha,
                expected_head_sha=bundle.head_sha,
                expected_policy_commit=bundle.policy_commit,
                expected_result_sha256=bundle.accepted_result_sha256,
                ledger_expired=True,
            )
            self.assertFalse(absent.admitted)
            self.assertEqual(absent.refusal_code, "absent_context")
            self.assertEqual(absent.recovery.action, "controlled_reenrollment")
            self.assertEqual(absent.recovery.command, "controlled-reenroll")

            saved_path = store.save(bundle)
            self.assertTrue(saved_path.is_file())

            fresh = store.load_for_fresh_process(
                bundle.transaction_id,
                expected_repository=bundle.repository,
                expected_pull_request=bundle.pull_request,
                expected_base_sha=bundle.base_sha,
                expected_head_sha=bundle.head_sha,
                expected_policy_commit=bundle.policy_commit,
                expected_result_sha256=bundle.accepted_result_sha256,
                expected_baseline_digest="c" * 64,
                verify_baseline_match=True,
                current_run_id=102,
            )
            self.assertTrue(fresh.admitted)
            self.assertEqual(fresh.bundle, bundle)

            overwritten = store.load_for_fresh_process(
                bundle.transaction_id,
                expected_repository=bundle.repository,
                expected_pull_request=bundle.pull_request,
                expected_base_sha=bundle.base_sha,
                expected_head_sha=bundle.head_sha,
                expected_policy_commit=bundle.policy_commit,
                expected_result_sha256=bundle.accepted_result_sha256,
                expected_baseline_digest="d" * 64,
                verify_baseline_match=True,
            )
            self.assertFalse(overwritten.admitted)
            self.assertEqual(
                overwritten.refusal_code, "overwritten_baseline_or_context"
            )

            mismatch = store.load_for_fresh_process(
                bundle.transaction_id,
                expected_repository=bundle.repository,
                expected_pull_request=bundle.pull_request,
                expected_base_sha=bundle.base_sha,
                expected_head_sha="f" * 40,
                expected_policy_commit=bundle.policy_commit,
                expected_result_sha256=bundle.accepted_result_sha256,
            )
            self.assertFalse(mismatch.admitted)
            self.assertEqual(mismatch.refusal_code, "snapshot_or_transaction_mismatch")
            self.assertIn("head_sha", mismatch.missing_or_invalid)

            clock[0] = now + timedelta(seconds=601)
            expired = store.load_for_fresh_process(
                bundle.transaction_id,
                expected_repository=bundle.repository,
                expected_pull_request=bundle.pull_request,
                expected_base_sha=bundle.base_sha,
                expected_head_sha=bundle.head_sha,
                expected_policy_commit=bundle.policy_commit,
                expected_result_sha256=bundle.accepted_result_sha256,
            )
            self.assertFalse(expired.admitted)
            self.assertEqual(expired.refusal_code, "expired_context")
            clock[0] = now

            wrong_key_store = RecoveryContextStore(
                handoff_dir, key=b"z" * 32, ttl_seconds=600, now=lambda: clock[0]
            )
            tampered = wrong_key_store.load_for_fresh_process(
                bundle.transaction_id,
                expected_repository=bundle.repository,
                expected_pull_request=bundle.pull_request,
                expected_base_sha=bundle.base_sha,
                expected_head_sha=bundle.head_sha,
                expected_policy_commit=bundle.policy_commit,
                expected_result_sha256=bundle.accepted_result_sha256,
            )
            self.assertFalse(tampered.admitted)
            self.assertEqual(tampered.refusal_code, "tampered_authentication_or_digest")

            saved_path.write_bytes(saved_path.read_bytes()[:40])
            truncated = store.load_for_fresh_process(
                bundle.transaction_id,
                expected_repository=bundle.repository,
                expected_pull_request=bundle.pull_request,
                expected_base_sha=bundle.base_sha,
                expected_head_sha=bundle.head_sha,
                expected_policy_commit=bundle.policy_commit,
                expected_result_sha256=bundle.accepted_result_sha256,
            )
            self.assertFalse(truncated.admitted)
            self.assertEqual(truncated.refusal_code, "truncated_or_corrupt_context")

    def test_handoff_store_rejects_bad_keys_without_storage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ReviewInputError, "key"):
                RecoveryContextStore(Path(directory) / "bad", key=b"short")
            self.assertEqual(list(Path(directory).iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "private recovery storage requires POSIX")
    def test_handoff_store_enforces_file_cap(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = RecoveryContextStore(Path(directory) / "capped", key=HANDOFF_KEY)
            for idx in range(MAX_RECOVERY_HANDOFF_FILES):
                tx_id = f"{idx:064x}"
                store.save(_sample_bundle(transaction_id=tx_id))
            with self.assertRaisesRegex(
                ReviewInputError, "aggregate storage budget exhausted"
            ):
                store.save(_sample_bundle(transaction_id="f" * 64))

    def test_signed_corrupt_envelopes_and_scalar_validators(self) -> None:
        for bad_kwargs in (
            {"repository": 123},
            {"repository": "bad repo"},
            {"base_ref": 123},
            {"base_ref": "../bad"},
            {"base_sha": 123},
            {"base_sha": "xyz"},
            {"transaction_id": 123},
            {"transaction_id": "xyz"},
            {"pull_request": 0},
            {"reservation_id": 123},
            {"reservation_id": "bad..token"},
            {"runtime_only_fields": "not-a-seq"},
        ):
            with self.assertRaises(ReviewInputError):
                _sample_bundle(**bad_kwargs)

        ensure_not_observation_only_evidence(None)

    @unittest.skipUnless(os.name == "posix", "private recovery storage requires POSIX")
    def test_signed_corrupt_handoff_envelopes(self) -> None:
        now = datetime(2026, 11, 11, 4, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            handoff_dir = Path(directory) / "handoff"
            handoff_dir.mkdir(mode=0o700)
            store = RecoveryContextStore(handoff_dir, key=HANDOFF_KEY, now=lambda: now)
            bundle = _sample_bundle()
            target = handoff_dir / f"{bundle.transaction_id}.json"

            def write_signed(doc: dict[str, object]) -> None:
                sig = store._signature(doc)
                target.write_text(
                    json.dumps({"document": doc, "authentication": sig}),
                    encoding="utf-8",
                )

            target.write_bytes(b"")
            target.chmod(0o600)
            self.assertEqual(
                store.load_for_fresh_process(
                    bundle.transaction_id,
                    expected_repository=bundle.repository,
                    expected_pull_request=1,
                    expected_base_sha=BASE,
                    expected_head_sha=HEAD,
                    expected_policy_commit=POLICY_COMMIT,
                    expected_result_sha256=bundle.accepted_result_sha256,
                ).refusal_code,
                "truncated_or_corrupt_context",
            )

            target.write_text(json.dumps({"wrong": 1}), encoding="utf-8")
            self.assertEqual(
                store.load_for_fresh_process(
                    bundle.transaction_id,
                    expected_repository=bundle.repository,
                    expected_pull_request=1,
                    expected_base_sha=BASE,
                    expected_head_sha=HEAD,
                    expected_policy_commit=POLICY_COMMIT,
                    expected_result_sha256=bundle.accepted_result_sha256,
                ).refusal_code,
                "truncated_or_corrupt_context",
            )

            base_doc = {
                "envelope_version": "original-recovery-handoff-v1",
                "saved_at": now.isoformat(),
                "expires_at": (now + timedelta(seconds=60)).isoformat(),
                "bundle": bundle.to_dict(),
            }
            for doc, expected_code in (
                (
                    {**base_doc, "envelope_version": "bad"},
                    "truncated_or_corrupt_context",
                ),
                ({**base_doc, "saved_at": "not-iso"}, "truncated_or_corrupt_context"),
                (
                    {
                        **base_doc,
                        "bundle": {
                            **bundle.to_dict(),
                            "accounting_version": PARTITIONED_ACTION_ACCOUNTING_VERSION,
                        },
                    },
                    "unsupported_v3_writer",
                ),
                (
                    {
                        **base_doc,
                        "bundle": {"schema_version": "caller-action-result-v1"},
                    },
                    "observation_only_not_authority",
                ),
                (
                    {
                        **base_doc,
                        "bundle": {**bundle.to_dict(), "bundle_sha256": "0" * 64},
                    },
                    "tampered_authentication_or_digest",
                ),
                (
                    {**base_doc, "bundle": {"bad": 1}},
                    "truncated_or_corrupt_context",
                ),
            ):
                write_signed(doc)
                res = store.load_for_fresh_process(
                    bundle.transaction_id,
                    expected_repository=bundle.repository,
                    expected_pull_request=1,
                    expected_base_sha=BASE,
                    expected_head_sha=HEAD,
                    expected_policy_commit=POLICY_COMMIT,
                    expected_result_sha256=bundle.accepted_result_sha256,
                )
                self.assertEqual(res.refusal_code, expected_code)

            write_signed(base_doc)
            all_mismatch = store.load_for_fresh_process(
                bundle.transaction_id,
                expected_repository="other/repo",
                expected_pull_request=99,
                expected_base_sha="0" * 40,
                expected_head_sha="f" * 40,
                expected_policy_commit="d" * 40,
                expected_result_sha256="e" * 64,
            )
            self.assertEqual(
                all_mismatch.refusal_code, "snapshot_or_transaction_mismatch"
            )
            self.assertEqual(len(all_mismatch.missing_or_invalid), 6)


@unittest.skipUnless(os.name == "posix", "private recovery storage requires POSIX")
class RecoveryContextMalformedEnvelopeTests(unittest.TestCase):
    def load(self, store, bundle):
        return store.load_for_fresh_process(
            bundle.transaction_id,
            expected_repository=bundle.repository,
            expected_pull_request=bundle.pull_request,
            expected_base_sha=bundle.base_sha,
            expected_head_sha=bundle.head_sha,
            expected_policy_commit=bundle.policy_commit,
            expected_result_sha256=bundle.accepted_result_sha256,
        )

    def test_malformed_authentication_refuses_selected_and_preserves_unrelated(self):
        now = datetime(2026, 11, 11, 12, tzinfo=timezone.utc)
        for authentication in ("é" * 64, "0" * 63, "G" * 64, "0" * 65, None, 1):
            with (
                self.subTest(authentication=authentication),
                tempfile.TemporaryDirectory() as directory,
            ):
                clock = [now]
                store = RecoveryContextStore(
                    Path(directory) / "handoff",
                    key=HANDOFF_KEY,
                    ttl_seconds=1,
                    now=lambda: clock[0],
                )
                bundle = _sample_bundle()
                target = store.save(bundle)
                envelope = json.loads(target.read_bytes())
                envelope["authentication"] = authentication
                target.write_text(json.dumps(envelope), encoding="utf-8")
                retained = target.read_bytes()
                decision = self.load(store, bundle)
                self.assertFalse(decision.admitted)
                self.assertEqual(decision.refusal_code, "truncated_or_corrupt_context")
                clock[0] = now + timedelta(seconds=2)
                self.assertEqual(store.prune_expired(), ())
                self.assertEqual(target.read_bytes(), retained)

    def test_selected_and_pruning_reads_are_bounded_before_parsing(self):
        import io

        from review_sensei.recovery_context import MAX_RECOVERY_CONTEXT_BUNDLE_BYTES

        with tempfile.TemporaryDirectory() as directory:
            store = RecoveryContextStore(Path(directory) / "handoff", key=HANDOFF_KEY)
            bundle = _sample_bundle()
            target = store.save(bundle)
            target.write_bytes(b"x" * (MAX_RECOVERY_CONTEXT_BUNDLE_BYTES + 20))
            reads = []

            class BoundedStream(io.BytesIO):
                def read(self, size=-1):
                    reads.append(size)
                    self_test.assertEqual(size, MAX_RECOVERY_CONTEXT_BUNDLE_BYTES + 1)
                    return super().read(size)

            self_test = self

            def opened(descriptor, *args, **kwargs):
                self.assertIsInstance(descriptor, int)
                self.assertIs(kwargs.get("closefd"), False)
                return BoundedStream(b"x" * (MAX_RECOVERY_CONTEXT_BUNDLE_BYTES + 20))

            with patch("review_sensei.recovery_context.os.fdopen", opened):
                self.assertEqual(
                    self.load(store, bundle).refusal_code,
                    "truncated_or_corrupt_context",
                )
                self.assertEqual(store.prune_expired(), ())
            self.assertEqual(reads, [MAX_RECOVERY_CONTEXT_BUNDLE_BYTES + 1] * 2)
            self.assertTrue(target.exists())

    def test_pruning_retains_untrusted_expiry_and_invalid_signed_ttl(self):
        now = datetime(2026, 11, 11, 12, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            store = RecoveryContextStore(
                Path(directory) / "handoff", key=HANDOFF_KEY, now=lambda: now
            )
            bundle = _sample_bundle()
            target = store.save(bundle)
            envelope = json.loads(target.read_bytes())
            envelope["document"]["expires_at"] = (
                now - timedelta(seconds=1)
            ).isoformat()
            # Old timestamp without a matching HMAC is not deletion authority.
            target.write_text(json.dumps(envelope), encoding="utf-8")
            self.assertEqual(store.prune_expired(), ())
            self.assertEqual(
                self.load(store, bundle).refusal_code,
                "tampered_authentication_or_digest",
            )
            # Even an authenticated envelope with a negative TTL is malformed.
            envelope["authentication"] = store._signature(envelope["document"])
            target.write_text(json.dumps(envelope), encoding="utf-8")
            retained = target.read_bytes()
            self.assertEqual(store.prune_expired(), ())
            self.assertEqual(target.read_bytes(), retained)

    def test_unserializable_document_fails_closed_without_pruning(self):
        for invalid in ("\ud800", float("nan")):
            with (
                self.subTest(invalid=repr(invalid)),
                tempfile.TemporaryDirectory() as directory,
            ):
                store = RecoveryContextStore(
                    Path(directory) / "handoff", key=HANDOFF_KEY
                )
                bundle = _sample_bundle()
                target = store.save(bundle)
                envelope = json.loads(target.read_bytes())
                envelope["document"]["invalid"] = invalid
                target.write_text(json.dumps(envelope), encoding="utf-8")
                retained = target.read_bytes()
                self.assertEqual(
                    self.load(store, bundle).refusal_code,
                    "truncated_or_corrupt_context",
                )
                self.assertEqual(store.prune_expired(), ())
                self.assertEqual(target.read_bytes(), retained)

    def test_pruning_directory_scan_is_bounded_and_preserves_all_entries_on_overflow(
        self,
    ):
        with tempfile.TemporaryDirectory() as directory:
            store = RecoveryContextStore(Path(directory) / "handoff", key=HANDOFF_KEY)
            target = store.save(_sample_bundle())
            visited = []

            def entries():
                for index in range(100):
                    visited.append(index)
                    yield SimpleNamespace(name=f"{index}.json")

            with patch("review_sensei.recovery_context.os.scandir") as scan:
                scan.return_value.__enter__.return_value = entries()
                with self.assertRaisesRegex(ReviewInputError, "entry cap exceeded"):
                    store.prune_expired()
            self.assertEqual(len(visited), 33)
            self.assertTrue(target.exists())

    def test_unreadable_unrelated_entry_is_preserved_and_selected_load_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            store = RecoveryContextStore(Path(directory) / "handoff", key=HANDOFF_KEY)
            bundle = _sample_bundle()
            target = store.save(bundle)
            with patch(
                "review_sensei.recovery_context.os.open",
                side_effect=PermissionError("synthetic"),
            ):
                self.assertEqual(store.prune_expired(), ())
                self.assertEqual(
                    self.load(store, bundle).refusal_code,
                    "truncated_or_corrupt_context",
                )
            self.assertTrue(target.exists())
            with patch.object(Path, "is_file", side_effect=OSError("synthetic")):
                self.assertEqual(store.prune_expired(), ())
            self.assertTrue(target.exists())

    def test_deep_or_overlong_numeric_json_refuses_without_pruning(self):
        for raw in (
            b"[" * 1100 + b"]" * 1100,
            b'{"document":{"n":'
            + b"1" * 5000
            + b'},"authentication":"'
            + b"0" * 64
            + b'"}',
        ):
            with (
                self.subTest(size=len(raw)),
                tempfile.TemporaryDirectory() as directory,
            ):
                store = RecoveryContextStore(
                    Path(directory) / "handoff", key=HANDOFF_KEY
                )
                bundle = _sample_bundle()
                target = store.save(bundle)
                target.write_bytes(raw)
                self.assertEqual(
                    self.load(store, bundle).refusal_code,
                    "truncated_or_corrupt_context",
                )
                self.assertEqual(store.prune_expired(), ())
                self.assertEqual(target.read_bytes(), raw)


class RecoveryContextPlatformPrivacyTests(unittest.TestCase):
    def test_non_posix_store_refuses_before_filesystem_access(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "handoff"
            key_file = Path(directory) / "not-read.key"
            store = RecoveryContextStore(root, key=HANDOFF_KEY)
            bundle = _sample_bundle()
            with (
                patch("review_sensei.recovery_context.os", SimpleNamespace(name="nt")),
                patch.object(
                    Path,
                    "open",
                    side_effect=AssertionError("must not open private files"),
                ),
            ):
                self.assertIsNone(
                    resolve_recovery_context_store(
                        None, None, artifacts_policy="diagnostics"
                    )
                )
                with self.assertRaisesRegex(
                    ReviewInputError, "unsupported on this platform"
                ):
                    resolve_recovery_context_store(
                        root, key_file, artifacts_policy="diagnostics"
                    )
                with self.assertRaisesRegex(
                    ReviewInputError, "unsupported on this platform"
                ):
                    store.save(bundle)
                with self.assertRaisesRegex(
                    ReviewInputError, "unsupported on this platform"
                ):
                    store.prune_expired()
                with self.assertRaisesRegex(
                    ReviewInputError, "unsupported on this platform"
                ):
                    store.load_for_fresh_process(
                        bundle.transaction_id,
                        expected_repository=bundle.repository,
                        expected_pull_request=bundle.pull_request,
                        expected_base_sha=bundle.base_sha,
                        expected_head_sha=bundle.head_sha,
                        expected_policy_commit=bundle.policy_commit,
                        expected_result_sha256=bundle.accepted_result_sha256,
                    )
            self.assertFalse(root.exists())
            self.assertFalse(key_file.exists())
