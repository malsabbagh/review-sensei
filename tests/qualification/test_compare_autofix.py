"""Synthetic contract and arithmetic checks. No live arm is available in CI."""

import itertools
import json
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from tests.qualification import compare_autofix as experiment

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures/autofix-comparison"
PLAN = FIXTURES / "synthetic-plan.json"
OBSERVATIONS = FIXTURES / "synthetic-observations.json"
REGISTRATION = "98f00f856ec5854800d2078abecc10125a44389024db63e94d522e05931edeb2"
OBSERVED = "e7ca5ef2a9a6bf2d9bd0f219d642a5f75227869573d87e30f09715f4eb38e0b6"


def rebind(record):
    record["assessment"]["run_sha256"] = experiment.digest(
        [record["case"], record["arm"], record["run"]]
    )


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.plan = experiment.read(PLAN)
        self.observations = experiment.read(OBSERVATIONS, OBSERVED)
        self.records = self.observations["records"]

    def report(self):
        return experiment.score(self.plan, self.observations, REGISTRATION)

    def first(self):
        return self.report()["cases"][0]["arms"]["direct"]

    def test_synthetic_demo_alternatives_and_failures(self):
        result = self.report()
        self.assertFalse(result["superiority_established"])
        self.assertEqual(result["recommendation"], "hold")
        self.assertIn("synthetic", result["holds"])
        first, interrupted, control, last = result["cases"]
        self.assertNotEqual(
            self.records[0]["run"]["candidate_sha256"],
            self.records[2]["run"]["candidate_sha256"],
        )
        self.assertEqual(first["pairs"]["integrated-vs-direct"], "tie")
        self.assertEqual(first["arms"]["integrated"]["reason"], "repaired")
        self.assertEqual(first["arms"]["standalone"]["reason"], "regression")
        self.assertEqual(first["pairs"]["integrated-vs-standalone"], "win")
        self.assertEqual(interrupted["arms"]["integrated"]["quality"], "pass")
        self.assertEqual(interrupted["arms"]["integrated"]["verified_model"], "unknown")
        self.assertEqual(interrupted["pairs"]["integrated-vs-direct"], "unverified")
        self.assertEqual(control["arms"]["standalone"]["reason"], "false-edit")
        self.assertEqual(control["arms"]["integrated"]["reason"], "justified-dispute")
        self.assertEqual(last["arms"]["integrated"]["reason"], "defect-remains")
        self.assertEqual(last["pairs"]["integrated-vs-direct"], "loss")
        self.assertEqual(last["arms"]["standalone"]["reason"], "missing-run")
        self.assertEqual(result["by_scope"]["multi-file"]["n"], 2)
        self.assertEqual(result["by_scope"]["single-file"]["n"], 2)
        self.assertEqual(
            result["overall"]["pairs"]["integrated-vs-direct"],
            {
                "n": 4,
                "win": 0,
                "tie": 2,
                "loss": 1,
                "unverified": 1,
                "net_wins_range": [-2, 0],
                "net_wins_without_one_range": [-2, 1],
            },
        )

    def test_frozen_inputs_and_rules_precede_observation(self):
        for obj, key in (
            (self.plan["cases"][0], "behavior_sha256"),
            (self.plan["cases"][0], "source_sha256"),
            (self.plan["setup"], "profile_sha256"),
            (self.plan["margins"], "active_saving_bps"),
        ):
            with self.subTest(key=key):
                old = obj[key]
                obj[key] = old + 1 if type(old) is int else "a" * 64
                with self.assertRaisesRegex(experiment.Refused, "registration-changed"):
                    self.report()
                obj[key] = old
        self.observations["registration_sha256"] = "a" * 64
        with self.assertRaisesRegex(experiment.Refused, "wrong-registration"):
            self.report()

    def test_public_controls_and_relabelled_synthetic_rejected(self):
        self.plan["population"] = "held-out"
        with self.assertRaisesRegex(experiment.Refused, "population"):
            experiment.freeze(self.plan)
        for case in self.plan["cases"]:
            case["repository_id"] = 1336322077
        for key, value in self.plan["setup"].items():
            if value == "synthetic":
                self.plan["setup"][key] = "example"
        with self.assertRaisesRegex(experiment.Refused, "public-control"):
            experiment.freeze(self.plan)
        for case in self.plan["cases"]:
            case["head"] = experiment.digest(["unit-test", case["case"]])[:40]
            case["finding"] = experiment.digest(["unit-finding", case["case"]])
        experiment.freeze(self.plan)
        first = self.plan["cases"][0]
        for key, value in (
            ("pr", 811),
            ("head", experiment.DEMO_HEADS[0]),
            ("finding", experiment.DEMO_FINDINGS[0]),
            *(("head", h) for h in experiment.PUBLIC_HEADS),
            *(("finding", f) for f in experiment.PUBLIC_FINDINGS),
        ):
            with self.subTest(key=key, value=value):
                old = first[key]
                first[key] = value
                with self.assertRaisesRegex(experiment.Refused, "public-control"):
                    experiment.freeze(self.plan)
                first[key] = old

    def private_plan_shape(self):
        # Invented identities for validation only. No held-out observation is made.
        plan = deepcopy(self.plan)
        plan["population"] = "held-out"
        for key, value in plan["setup"].items():
            if value == "synthetic":
                plan["setup"][key] = "unit-test"
        for case in plan["cases"]:
            case["repository_id"] = 1
            case["head"] = experiment.digest(["unit-head", case["case"]])[:40]
            case["finding"] = experiment.digest(["unit-finding", case["case"]])
        return plan

    def test_one_case_per_repository_and_pr_even_across_revisions(self):
        plan = self.private_plan_shape()
        first, second = plan["cases"][:2]
        second["pr"] = first["pr"]
        self.assertNotEqual(second["head"], first["head"])
        self.assertNotEqual(second["finding"], first["finding"])
        with self.assertRaisesRegex(experiment.Refused, "duplicate-subject"):
            experiment.freeze(plan)
        second["repository_id"] = 2
        self.assertEqual(len(experiment.freeze(plan)["slots"]), 4)

    def test_repeated_time_is_bounded_when_active_time_is_unknown(self):
        record = self.records[3]
        metrics = record["run"]["metrics"]
        metrics.update(active_ms=None, elapsed_ms=4, repeated_active_ms=4)
        rebind(record)
        report = self.report()
        self.assertIn("unknown-metrics", report["holds"])
        usage = report["overall"]["arms"]["direct"]["metrics"]
        self.assertIsNone(usage["active_ms"]["total"])
        self.assertEqual(usage["repeated_active_ms"]["known_sum"], 4)
        metrics["repeated_active_ms"] = 5
        rebind(record)
        with self.assertRaisesRegex(experiment.Refused, "metric-range"):
            self.report()

    def test_measured_zero_time_requires_zero_savings_and_zero_actual(self):
        cases = self.report()["cases"]
        for case in cases:
            for row in case["arms"].values():
                row["metrics"]["active_ms"] = 0
        for target, actual, held in ((0, 0, False), (0, 1, True), (1, 0, True)):
            with self.subTest(target=target, actual=actual):
                self.plan["margins"]["active_saving_bps"] = target
                cases[0]["arms"]["integrated"]["metrics"]["active_ms"] = actual
                reasons = experiment.holds(
                    self.plan, cases, experiment.summarize(cases)
                )
                for arm in ("direct", "standalone"):
                    self.assertEqual(("active_ms-vs-" + arm) in reasons, held)

    def test_budget_is_inclusive_and_requires_a_frozen_digest(self):
        record = self.records[3]
        self.assertEqual(self.plan["setup"]["authorized_microusd"], 0)
        record["run"]["metrics"]["cost_microusd"] = 0
        rebind(record)
        self.assertNotIn(
            "budget-exceeded", self.report()["cases"][1]["arms"]["direct"]["issues"]
        )
        self.plan["setup"]["budget_sha256"] = None
        with self.assertRaises(experiment.Refused):
            experiment.freeze(self.plan)
        del self.plan["setup"]["budget_sha256"]
        with self.assertRaises(experiment.Refused):
            experiment.freeze(self.plan)

    def test_native_and_assessment_receipts_cannot_overlap_across_arms(self):
        plan = self.private_plan_shape()
        plan["native_authorization_sha256"] = experiment.digest("unit consent")
        frozen = experiment.freeze(plan)
        pin = frozen["registration_sha256"]
        records = self.records[:2]
        for record in records:
            run = record["run"]
            run["binding_sha256"] = frozen["slots"][record["case"]][record["arm"]]
            run["reported_model"] = run["verified_model"] = plan["setup"]["model"]
            rebind(record)
        observations = {"registration_sha256": pin, "records": records}
        for target, other in (records, records[::-1]):
            with self.subTest(arm=target["arm"]):
                native = {
                    "authorization_sha256": plan["native_authorization_sha256"],
                    "decision": "withheld",
                    "candidate_sha256": target["run"]["candidate_sha256"],
                    "receipt_sha256": experiment.digest("independent receipt"),
                }
                target["assessment"]["native"] = native
                result = experiment.score(plan, observations, pin)
                self.assertEqual(
                    result["cases"][0]["arms"][target["arm"]]["native"], "withheld"
                )
                native["receipt_sha256"] = other["assessment"]["receipt_sha256"]
                with self.assertRaisesRegex(experiment.Refused, "reused-receipt"):
                    experiment.score(plan, observations, pin)
                target["assessment"]["native"] = None

    def test_one_repair_or_duplicate_subject_cannot_establish_sample(self):
        cases = self.plan["cases"]
        cases[0]["finding"] = cases[1]["finding"]
        with self.assertRaisesRegex(experiment.Refused, "duplicate-subject"):
            experiment.freeze(self.plan)
        self.plan["cases"] = cases[1:3]
        with self.assertRaisesRegex(experiment.Refused, "sample"):
            experiment.freeze(self.plan)
        self.plan["margins"]["min_defects"] = 1
        with self.assertRaisesRegex(experiment.Refused, "sample"):
            experiment.freeze(self.plan)

    def test_swap_or_stale_candidate_never_implies_failure_or_success(self):
        first, second = self.records[:2]
        first["assessment"], second["assessment"] = (
            second["assessment"],
            first["assessment"],
        )
        for row in list(self.report()["cases"][0]["arms"].values())[:2]:
            self.assertEqual(row["reason"], "receipt-mismatch")
            self.assertEqual(row["quality"], "unverified")
        first["assessment"], second["assessment"] = (
            second["assessment"],
            first["assessment"],
        )
        first["run"]["candidate_sha256"] = "c" * 64
        self.assertEqual(self.first()["reason"], "receipt-mismatch")
        first["run"]["binding_sha256"] = second["run"]["binding_sha256"]
        first["run"]["metrics"]["provider_calls"] = 2
        rebind(first)
        row = self.first()
        self.assertIn("setup-mismatch", row["issues"])
        self.assertIsNone(row["metrics"]["provider_calls"])
        self.assertEqual(row["quality"], "unverified")

    def test_unknown_and_mismatched_behavior_are_distinct_from_failure(self):
        assessment = self.records[0]["assessment"]
        for key, value, expected in (
            ("baseline", "pass", "wrong-baseline"),
            ("baseline_regressions", "unknown", "wrong-baseline"),
            ("behavior", "unknown", "missing-checks"),
            ("coverage", "partial", "review-incomplete"),
            ("scope", "fail", "out-of-scope"),
        ):
            with self.subTest(field=key):
                old = assessment[key]
                assessment[key] = value
                self.assertEqual(self.first()["reason"], expected)
                assessment[key] = old

    def test_partial_held_and_missing_remain_in_denominator(self):
        record = self.records[0]
        for status in ("failed", "cancelled", "held", "partial", "unavailable"):
            with self.subTest(status=status):
                record["run"]["status"] = status
                rebind(record)
                result = self.report()
                self.assertEqual(self.first()["quality"], "unverified")
                self.assertEqual(
                    result["overall"]["arms"]["direct"]["status"][status], 1
                )
                self.assertEqual(
                    result["overall"]["pairs"]["integrated-vs-direct"]["n"], 4
                )
        self.records.clear()
        result = self.report()
        self.assertEqual(
            result["overall"]["pairs"]["integrated-vs-direct"]["unverified"], 4
        )
        self.assertEqual(result["recommendation"], "hold")

    def test_identity_isolation_and_interruption_are_checked_separately(self):
        record = self.records[0]
        for key, value, issue in (
            ("verified_model", None, "model-unverified"),
            ("reported_model", "private-provider-alias", "model-unverified"),
            ("isolated", False, "isolation-unverified"),
            ("interruption", "after-generation", "interruption-mismatch"),
        ):
            with self.subTest(key=key):
                old = record["run"][key]
                record["run"][key] = value
                rebind(record)
                report = self.report()
                self.assertIn(issue, self.first()["issues"])
                self.assertEqual(
                    report["cases"][0]["pairs"]["integrated-vs-direct"], "unverified"
                )
                self.assertNotIn("private-provider-alias", json.dumps(report))
                record["run"][key] = old

    def test_unavailable_cost_and_repeated_work_are_never_imputed(self):
        record = self.records[3]
        record["run"]["metrics"].update(
            provider_calls=3,
            repeated_calls=1,
            active_ms=4,
            repeated_active_ms=2,
            cost_microusd=0,
        )
        rebind(record)
        result = self.report()
        metrics = result["overall"]["arms"]["direct"]["metrics"]
        self.assertEqual(
            metrics["cost_microusd"], {"known_n": 1, "known_sum": 0, "total": None}
        )
        self.assertEqual(
            metrics["input_tokens"], {"known_n": 0, "known_sum": None, "total": None}
        )
        self.assertEqual(metrics["provider_calls"]["known_sum"], 3)
        self.assertEqual(metrics["repeated_calls"]["known_sum"], 1)
        self.assertEqual(metrics["repeated_active_ms"]["known_sum"], 2)
        self.assertIn("unknown-metrics", result["holds"])
        record["run"]["metrics"]["cost_microusd"] = 1
        rebind(record)
        self.assertIn(
            "budget-exceeded", self.report()["cases"][1]["arms"]["direct"]["issues"]
        )
        record["run"]["metrics"]["repeated_calls"] = 4
        with self.assertRaisesRegex(experiment.Refused, "metric-range"):
            self.report()

    def test_interrupted_recovery_preserves_usage_and_replay_has_no_new_calls(self):
        record = self.records[5]
        record["run"].update(verified_model="synthetic")
        record["run"]["metrics"].update(provider_calls=1, repeated_calls=0)
        rebind(record)
        self.assertEqual(
            self.report()["cases"][1]["pairs"]["integrated-vs-direct"], "win"
        )
        record["run"]["metrics"]["repeated_calls"] = 1
        rebind(record)
        result = self.report()
        self.assertEqual(
            result["cases"][1]["pairs"]["integrated-vs-direct"], "unverified"
        )
        self.assertIn(
            "recovery-unverified", result["cases"][1]["arms"]["integrated"]["issues"]
        )
        self.assertEqual(
            result["overall"]["arms"]["integrated"]["metrics"]["repeated_calls"][
                "known_sum"
            ],
            1,
        )
        record["run"]["recovery"] = "repeated"
        rebind(record)
        self.assertEqual(
            self.report()["cases"][1]["pairs"]["integrated-vs-direct"], "win"
        )

    def test_denies_malformed_metrics_and_undeclared_replays(self):
        for key, value in (
            ("input_tokens", True),
            ("elapsed_ms", -1),
            ("provider_calls", 1.0),
            ("repeated_active_ms", 1),
            ("cost_microusd", 2**53),
        ):
            with self.subTest(key=key):
                self.records[0]["run"]["metrics"][key] = value
                with self.assertRaises(experiment.Refused):
                    self.report()
                self.records[0]["run"]["metrics"][key] = None

    def test_duplicate_or_unregistered_attempts_and_copied_receipts_refused(self):
        self.records.append(deepcopy(self.records[0]))
        with self.assertRaisesRegex(experiment.Refused, "duplicate-slot"):
            self.report()
        self.records[-1]["case"] = "C9999"
        with self.assertRaisesRegex(experiment.Refused, "unexpected-slot"):
            self.report()
        self.records.pop()
        for field, key, reason in (
            ("run", "copy_sha256", "reused-copy"),
            ("run", "execution_sha256", "reused-receipt"),
            ("assessment", "receipt_sha256", "reused-receipt"),
        ):
            old = self.records[0][field][key]
            self.records[0][field][key] = self.records[1][field][key]
            with self.assertRaisesRegex(experiment.Refused, reason):
                self.report()
            self.records[0][field][key] = old

    def test_copy_cannot_double_as_a_receipt_in_any_slot(self):
        for target, source, kind, field in (
            (0, 0, "run", "execution_sha256"),
            (0, 1, "assessment", "receipt_sha256"),
            (2, 1, "run", "execution_sha256"),
        ):
            with self.subTest(target=target, source=source, field=field):
                observations = deepcopy(self.observations)
                records = observations["records"]
                record = records[target]
                record["run"]["copy_sha256"] = records[source][kind][field]
                rebind(record)
                with self.assertRaisesRegex(experiment.Refused, "reused-copy"):
                    experiment.score(self.plan, observations, REGISTRATION)

    def test_replay_is_not_native_and_native_cannot_override_regression(self):
        record = self.records[1]
        run = record["run"]
        assessment = record["assessment"]
        assessment["review"] = "replay"
        self.assertEqual(
            self.report()["cases"][0]["arms"]["standalone"]["native"], "not-run"
        )
        assessment["native"] = {
            "decision": "approved",
            "candidate_sha256": run["candidate_sha256"],
            "receipt_sha256": "e" * 64,
            "authorization_sha256": "a" * 64,
        }
        with self.assertRaisesRegex(experiment.Refused, "native-not-authorized"):
            self.report()
        self.plan["native_authorization_sha256"] = "a" * 64
        with self.assertRaisesRegex(experiment.Refused, "native-not-authorized"):
            experiment.freeze(self.plan)
        experiment.check_assessment(assessment, run, self.plan)
        self.assertEqual(
            experiment.quality(self.plan["cases"][0], run, assessment),
            ("fail", "regression"),
        )
        assessment["native"]["candidate_sha256"] = "f" * 64
        with self.assertRaisesRegex(experiment.Refused, "native-candidate"):
            experiment.check_assessment(assessment, run, self.plan)

    def test_sensitivity_bounds_match_enumerating_unresolved_pairs(self):
        values = {"win": [1], "loss": [-1], "tie": [0], "unverified": [-1, 0, 1]}
        for results in itertools.product(values, repeat=4):
            counts = experiment.paired_counts(results)
            possible = list(itertools.product(*(values[x] for x in results)))
            complete = [sum(row) for row in possible]
            without = [sum(row) - element for row in possible for element in row]
            self.assertEqual(counts["net_wins_range"], [min(complete), max(complete)])
            self.assertEqual(
                counts["net_wins_without_one_range"], [min(without), max(without)]
            )
        self.assertIsNone(
            experiment.paired_counts(["win"])["net_wins_without_one_range"]
        )

    def test_margin_arithmetic_includes_both_comparators(self):
        # Unit arithmetic only. No run, version, route, receipt or performance claim.
        result = self.report()
        cases = result["cases"]
        for case in cases:
            for arm, row in case["arms"].items():
                row.update(
                    quality="pass", coverage="complete", issues=[], reason="repaired"
                )
                row["metrics"] = dict.fromkeys(experiment.METRICS, 0)
                row["metrics"].update(
                    active_ms=9 if arm == "integrated" else 10, cost_microusd=1
                )
            case["pairs"] = dict.fromkeys(case["pairs"], "tie")

        def holds():
            return experiment.holds(self.plan, cases, experiment.summarize(cases))

        self.assertEqual(holds(), ["synthetic"])
        cases[0]["arms"]["direct"]["metrics"]["active_ms"] = 9
        cases[0]["arms"]["standalone"]["metrics"]["cost_microusd"] = 0
        cases[0]["pairs"]["integrated-vs-standalone"] = "loss"
        self.assertEqual(
            set(holds()),
            {
                "synthetic",
                "active_ms-vs-direct",
                "cost_microusd-vs-standalone",
                "quality-vs-standalone",
            },
        )
        cases[0]["arms"]["integrated"]["reason"] = "regression"
        self.assertIn("integrated-safety-failure", holds())

    def test_isolated_command_pins_both_files_and_replays_without_disclosing_inputs(
        self,
    ):
        with tempfile.TemporaryDirectory() as directory:

            def invoke(*args):
                return subprocess.run(
                    [
                        sys.executable,
                        "-IB",
                        str(Path(experiment.__file__).resolve()),
                        *args,
                    ],
                    cwd=directory,
                    env={},
                    capture_output=True,
                    text=True,
                )

            frozen = invoke("freeze", PLAN)
            self.assertEqual(frozen.returncode, 0, frozen.stderr)
            self.assertEqual(
                json.loads(frozen.stdout)["registration_sha256"], REGISTRATION
            )
            args = (
                "score",
                PLAN,
                OBSERVATIONS,
                "--registration-sha256",
                REGISTRATION,
                "--observations-sha256",
                OBSERVED,
            )
            first = invoke(*args)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stdout, invoke(*args).stdout)
            self.assertEqual(
                json.loads(first.stdout)["provider_calls_during_scoring"], 0
            )
            for key in ("head", "finding", "evidence_sha256", "context_sha256"):
                self.assertNotIn(self.plan["cases"][0][key], first.stdout)
            denied = invoke(*args[:-1], "a" * 64)
            self.assertEqual(denied.returncode, 2)
            self.assertEqual(
                json.loads(denied.stdout), {"refused": "observations-changed"}
            )
            bad = Path(directory) / "private-file.json"
            bad.write_text('{"private":"private-data","private":0}')
            rejected = invoke("freeze", bad)
            self.assertEqual(rejected.returncode, 2)
            self.assertEqual(
                json.loads(rejected.stdout), {"refused": "duplicate-field"}
            )
            self.assertNotIn(directory, rejected.stdout + rejected.stderr)
