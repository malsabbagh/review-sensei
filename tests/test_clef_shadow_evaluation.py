"""Paired full-diff auditing is offline; controls do not qualify a provider."""

import copy
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts import evaluate_clef_shadow as bench

D = bench.digest
ROOT = Path(__file__).resolve().parents[1]


def paired_example():
    # Reuse both frozen synthetic fixture sets without exposing model labels to auditors.
    v1 = ROOT / "evaluation/v1"
    primary = (
        ROOT / "evaluation/decision-equivalence/blind-v1/inputs.json"
    ).read_bytes()
    corpus = json.loads((v1 / "corpus.json").read_text())
    patches = sorted(
        x for x in (f["path"] for f in corpus["files"]) if x.startswith("diffs/")
    )
    cohort = {
        "version": 1,
        "kind": "synthetic",
        "sampling_seed": D("seed"),
        "agreement_sample": 2,
        "cases": [],
    }
    pairs = {}
    by_key = []
    for i, (off, shadow, amount, why) in enumerate(
        [
            (
                "request_changes",
                "approve",
                1,
                "disproven_verified",
            ),  # Clef-induced miss
            ("hold", "approve", 1, "optional_carveout"),  # genuinely clean
            ("approve", "approve", 0, None),  # shared discovery miss
            ("approve", "approve", 0, None),  # independently clean
            ("request_changes", "request_changes", 2, "disproven_verified"),
            ("hold", "hold", 1, None),  # not sampled
        ]
    ):
        b = {
            "pr_sha256": D(i),
            "base_sha": "1" * 40,
            "head_sha": D(i + 10)[:40],
            "runtime_sha": "2" * 40,
            "diff_sha256": hashlib.sha256((v1 / patches[i]).read_bytes()).hexdigest(),
            "primary_sha256": hashlib.sha256(primary).hexdigest(),
            "policy_sha256": D("policy"),
            "evidence_scope": "none",
            "evidence_scope_sha256": D(["none", []]),
        }
        inv = [D([i, n]) for n in range(amount)]
        c = {
            "binding": b,
            "inventory": inv,
            "clean_control": i in (1, 3),
            "eligible": True,
        }
        cohort["cases"].append(c)
        k = D(b)
        by_key.append(k)
        arms = {}
        for mode, verdict in (("off", off), ("shadow", shadow)):
            findings = list(inv) if verdict == "request_changes" else []
            if i == 4 and mode == "shadow":
                findings.pop()
            arms[mode] = {
                "binding": dict(b),
                "verdict": verdict,
                "blockers": findings,
                "handoffs": [D("operator")] if verdict == "hold" else [],
                "operator_seconds": 24 if i == 1 and mode == "off" else None,
            }
        arms["decisions"] = {
            x: {
                "dispatch": "completed" if i != 5 else "possibly_accepted",
                "settled_at_round": 0 if i not in (1, 5) else None,
                "unprocessed_reason": (
                    "analysis_incomplete"
                    if i == 1
                    else "transport_timeout"
                    if i == 5
                    else None
                ),
                "clearance": why if x == inv[-1] else None,
            }
            for x in inv
        }
        pairs[k] = arms
    capture = {"cohort_sha256": bench.freeze(cohort), "pairs": pairs}
    return cohort, capture, by_key


def verdicts(cohort, capture, keys):
    manifest, _ = bench.prepare(cohort, capture)
    truth = {"manifest_sha256": D(manifest), "audits": {}}
    matches = {}
    for i, case in enumerate(cohort["cases"]):
        k = keys[i]
        if k not in manifest["full_diffs"]:
            continue
        defect = D(["blind", i])
        gold = {defect: "serious"} if i in {0, 2, 4} else {}
        truth["audits"][k] = {
            "diff_sha256": case["binding"]["diff_sha256"],
            "status": "full_diff",
            "blockers": gold,
        }
        matches[k] = {
            b: defect if j == 0 and gold else None
            for j, b in enumerate(case["inventory"])
        }
    return truth, {"truth_sha256": D(truth), "matches": matches}


class ShadowEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.co, self.cap, self.keys = paired_example()
        self.truth, self.rec = verdicts(self.co, self.cap, self.keys)

    def test_scope_drift_refuses_pair(self):
        self.cap["pairs"][self.keys[0]]["shadow"]["binding"].update(
            evidence_scope="configured",
            evidence_scope_sha256=D(["configured", ["**"], None]),
        )
        with self.assertRaises(ValueError):
            bench.prepare(self.co, self.cap)

    def test_blind_manifest_samples_both_arms_and_every_clearance_even_on_retained_hold(
        self,
    ):
        m, g = bench.prepare(self.co, self.cap)
        self.assertEqual(set(m["full_diffs"]), set(self.keys[:5]))
        self.assertEqual(g["disagreement"], {self.keys[i] for i in [0, 1, 4]})
        self.assertEqual(g["clean_control"], {self.keys[i] for i in [1, 3]})
        self.assertEqual(g["agreed_approval"], {self.keys[i] for i in [2, 3]})
        for v in m["full_diffs"].values():
            self.assertEqual(
                set(v), {"pr_sha256", "base_sha", "head_sha", "diff_sha256"}
            )
        self.assertNotIn("serious", json.dumps(m))
        self.assertNotIn("approve", json.dumps(m))
        self.co["agreement_sample"] = 1
        self.cap["cohort_sha256"] = bench.freeze(self.co)
        subset, groups = bench.prepare(self.co, self.cap)
        self.assertEqual(len(groups["agreed_approval"]), 1)
        self.cap["pairs"] = dict(reversed(list(self.cap["pairs"].items())))
        self.assertEqual(subset, bench.prepare(self.co, self.cap)[0])

    def test_distinguishes_spurious_blocker_new_miss_and_shared_discovery_miss(self):
        r = bench.score(self.co, self.cap, self.truth, self.rec)
        self.assertEqual(
            (r["eligible_prs"], r["fully_audited_prs"], r["not_sampled_prs"]), (6, 5, 1)
        )
        self.assertEqual(r["coverage"]["clef_introduced_missed_serious"], 1)
        self.assertEqual(r["coverage"]["shared_discovery_missed_serious"], 1)
        self.assertEqual(r["coverage"]["shared_unsafe_approval_prs"], 1)
        self.assertEqual(
            r["verified_false_blockers_avoided"],
            {"optional_carveout": 1, "disproven_verified": 1},
        )
        self.assertEqual(
            r["correct_unattended_per_audited_eligible"]["shadow"]["correct"], 3
        )
        self.assertEqual(
            r["correct_unattended_per_audited_eligible"]["off"]["correct"], 2
        )
        self.assertEqual(r["eligible_workload"]["off"]["measured_operator_seconds"], 24)
        self.assertIsNone(r["eligible_workload"]["shadow"]["measured_operator_seconds"])
        self.assertEqual(r["eligible_workload"]["off"]["projected_handoffs"], 2)
        self.assertEqual(r["settled_at_round"], {"0": 3, "1": 0, "2": 0, "3": 0})
        self.assertEqual(r["dispatch_states"]["possibly_accepted"], 1)
        self.assertEqual(r["unprocessed_reasons"]["analysis_incomplete"], 1)
        self.assertFalse(r["rollout_authorized"])

    def test_denominators_incomplete_audits_unknown_mapping_and_unobserved_time(self):
        del self.truth["audits"][self.keys[0]]
        del self.rec["matches"][self.keys[0]]
        self.truth["audits"][self.keys[1]].update(status="unknown", blockers={})
        self.rec["matches"][self.keys[1]] = {}
        self.rec["matches"][self.keys[4]].clear()
        self.rec["truth_sha256"] = D(self.truth)
        r = bench.score(self.co, self.cap, self.truth, self.rec)
        self.assertEqual(
            (r["missing_or_incomplete_audits"], r["fully_audited_prs"]), (2, 3)
        )
        self.assertEqual(r["coverage"]["unmapped_discovery_prs"], 1)
        self.assertEqual(
            r["correct_unattended_per_audited_eligible"]["off"][
                "verdict_accuracy_unknown_prs"
            ],
            1,
        )
        self.assertEqual(r["coverage"]["clef_introduced_missed_serious"], 0)
        self.truth["audits"].clear()
        r = bench.score(
            self.co,
            self.cap,
            self.truth,
            {"truth_sha256": D(self.truth), "matches": {}},
        )
        self.assertIsNone(
            r["correct_unattended_per_audited_eligible"]["shadow"]["ratio"]
        )

    def test_mismatched_head_base_runtime_or_frozen_discovery_rejected(self):
        k = self.keys[1]
        for field in self.co["cases"][1]["binding"]:
            with self.subTest(field=field):
                cap = copy.deepcopy(self.cap)
                cap["pairs"][k]["shadow"]["binding"][field] = "0" * len(
                    cap["pairs"][k]["off"]["binding"][field]
                )
                with self.assertRaises(ValueError):
                    bench.prepare(self.co, cap)
        cap = copy.deepcopy(self.cap)
        cap["pairs"][k]["off"]["operator_seconds"] = 666
        with self.assertRaises(ValueError):
            bench.score(self.co, cap, self.truth, self.rec)
        self.truth["audits"][k]["diff_sha256"] = "1" * 64
        self.rec["truth_sha256"] = D(self.truth)
        with self.assertRaises(ValueError):
            bench.score(self.co, self.cap, self.truth, self.rec)

    def test_missing_pair_duplicate_pr_invalid_state_unmapped_defects_and_negative_control(
        self,
    ):
        co, cap, kk = self.co, self.cap, self.keys[0]
        c = copy.deepcopy(cap)
        del c["pairs"][kk]
        with self.assertRaises(ValueError):
            bench.prepare(co, c)
        co2 = copy.deepcopy(co)
        co2["cases"].append(co2["cases"][0])
        with self.assertRaises(ValueError):
            bench.freeze(co2)
        c = copy.deepcopy(cap)
        next(iter(c["pairs"][kk]["decisions"].values()))["dispatch"] = "retry"
        with self.assertRaises(ValueError):
            bench.prepare(co, c)
        r = copy.deepcopy(self.rec)
        candidate = co["cases"][0]["inventory"][0]
        r["matches"][kk][candidate] = D("invented")
        with self.assertRaises(ValueError):
            bench.score(co, cap, self.truth, r)
        co["kind"] = "checker_661"
        with self.assertRaises(ValueError):
            bench.freeze(co)

    def test_cli_offline_and_invalid_capture_does_not_echo_free_text(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("socket.socket.connect", side_effect=AssertionError),
        ):
            paths = [Path(tmp) / x for x in ("cohort", "capture", "truth", "matches")]
            for p, v in zip(
                paths, [self.co, self.cap, self.truth, self.rec], strict=True
            ):
                p.write_text(json.dumps(v))
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(bench.main(["score", *map(str, paths)]), 0)
            self.assertEqual(json.loads(out.getvalue())["evidence_kind"], "synthetic")
            for bad in ('{"raw":"private-string"}', '{"x":1,"x":"private-string"}'):
                paths[1].write_text(bad)
                with redirect_stdout(io.StringIO()), redirect_stderr(err):
                    self.assertEqual(bench.main(["prepare", *map(str, paths[:2])]), 2)
                self.assertNotIn("private-string", err.getvalue())
