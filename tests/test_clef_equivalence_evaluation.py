"""Check the offline grading and response handling, not model quality."""

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from scripts import evaluate_clef_equivalence as evaluation


class ClefEquivalenceEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.corpus = evaluation.load_corpus()
        cls.controls = evaluation.build_report(cls.corpus)["controls"]
        cls.packet = evaluation.build_report(cls.corpus, canary=True)

    def test_known_correct_scores_and_observationless_baseline(self):
        truth = self.controls["label_oracle"]
        self.assertEqual(
            (truth["cases"], truth["pairs"], truth["captured_calls"]), (6, 10, 6)
        )
        self.assertEqual(
            truth["pair_scores"],
            dict(
                supported_matches=5,
                false_matches=0,
                missed_matches=0,
                wrong_witnesses=0,
                correct_distinctions=3,
                incorrect_distinctions=0,
                correct_abstentions=2,
                unnecessary_abstentions=0,
                unobserved=0,
            ),
        )
        self.assertEqual(
            truth["link_scores"],
            dict(correct_links=2, false_links=0, missed_links=0, correct_no_links=4),
        )
        baseline = self.controls["disabled"]
        self.assertEqual(baseline["captured_calls"], 0)
        self.assertEqual(baseline["pair_scores"]["unobserved"], 10)
        self.assertEqual(baseline["pair_scores"]["correct_abstentions"], 0)
        self.assertEqual(baseline["pair_scores"]["missed_matches"], 5)
        self.assertEqual(baseline["link_scores"]["missed_links"], 2)
        for case in truth["results"]:
            if case["case"] in {"two_matching_priors", "uncertain_competitor"}:
                self.assertFalse(case["linked"])
                self.assertGreater(case["pair_scores"]["supported_matches"], 0)

    def test_overmatching_records_false_links_even_with_a_uniqueness_gate(self):
        result = self.controls["always_match_first_line"]
        counts = result["pair_scores"]
        self.assertEqual(
            tuple(
                counts[key]
                for key in (
                    "false_matches",
                    "missed_matches",
                    "wrong_witnesses",
                    "correct_abstentions",
                )
            ),
            (10, 5, 5, 0),
        )
        self.assertEqual(result["link_scores"]["missed_links"], 2)
        self.assertEqual(result["link_scores"]["correct_links"], 0)
        self.assertEqual(
            result["link_scores"]["false_links"],
            sum(len(row["linked"]) for row in result["results"]),
        )

    def test_reassigning_question_ids_does_not_change_labels_or_final_links(self):
        original = self.controls["label_oracle"]
        reordered = self.controls["label_oracle_reordered"]
        self.assertEqual(original["pair_scores"], reordered["pair_scores"])
        self.assertEqual(original["link_scores"], reordered["link_scores"])
        for old, new in zip(original["results"], reordered["results"], strict=True):
            self.assertEqual(old["pairs"], new["pairs"])
            self.assertEqual(old["linked"], new["linked"])
            if len(old["pairs"]) > 1:
                self.assertNotEqual(
                    old["requests"][0]["wire_sha256"], new["requests"][0]["wire_sha256"]
                )

    def test_canary_body_is_exact_and_contains_no_gold_labels_or_keys(self):
        packet = self.packet
        self.assertEqual(packet["evidence"], "offline_canary_packet")
        self.assertEqual(packet["url"], "https://ollama.com/v1/systemone")
        self.assertEqual(packet["budget"]["calls"], 1)
        self.assertEqual(
            hashlib.sha256(packet["body"].encode()).hexdigest(), packet["wire_sha256"]
        )
        body = json.loads(packet["body"])
        self.assertEqual(
            (set(body), body["model"]), ({"model", "state", "questions"}, "clef")
        )
        self.assertEqual(len(body["questions"]), 2)
        self.assertIn("attempts = 1", body["state"]["new_finding"]["current_code"])
        for hidden in (
            evaluation.KEY,
            "label_oracle",
            "expected_link",
            "link_reason",
            "reset_retry_count",
        ):
            self.assertNotIn(hidden, packet["body"])
        self.assertFalse(
            any("label" in row for row in body["state"]["prior_findings"].values())
        )

    def test_later_quality_runs_can_select_only_a_frozen_packet(self):
        alternative = evaluation.build_report(
            self.corpus, canary=True, case_id="opaque_expiry_helper"
        )
        self.assertNotEqual(alternative["wire_sha256"], self.packet["wire_sha256"])
        self.assertEqual(alternative["case"], "opaque_expiry_helper")
        self.assertEqual(alternative["budget"]["calls"], 1)
        with self.assertRaisesRegex(ValueError, "unknown case"):
            evaluation.build_report(self.corpus, canary=True, case_id="not-a-fixture")

    def test_frozen_corpus_refuses_ad_hoc_label_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "corpus.json"
            edited = json.loads(evaluation.CORPUS.read_text())
            edited["cases"][0]["expected_link"] = None
            path.write_text(json.dumps(edited), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "digest does not match"):
                evaluation.load_corpus(path)

    @staticmethod
    def observation(witness="same_at_2"):
        # A separate hand-written wire reply, not generated using the gold scorer.
        def answer(choice):
            return {
                "type": "choice",
                "choice": choice,
                "confidence": 1.0,
                "probabilities": {
                    key: float(key == choice)
                    for key in (
                        "same_at_1",
                        "same_at_2",
                        "same_at_3",
                        "same_at_4",
                        "distinct_operations",
                        "uncertain",
                    )
                },
            }

        return {
            "model": "clef",
            "answers": {"old0": answer(witness), "old1": answer("distinct_operations")},
            "usage": {"input_tokens": 123, "output_tokens": 0},
            "unexpected_vendor_text": "raw-provider-field-must-not-be-retained",
        }

    def replay(self, document, *, wire_sha=None):
        with tempfile.TemporaryDirectory() as folder:
            response = Path(folder) / "response.json"
            response.write_text(json.dumps(document), encoding="utf-8")
            output, errors = io.StringIO(), io.StringIO()
            with redirect_stdout(output), redirect_stderr(errors):
                code = evaluation.main(
                    [
                        "--replay-canary",
                        str(response),
                        "--sent-sha256",
                        wire_sha or self.packet["wire_sha256"],
                    ]
                )
        text = output.getvalue()
        self.assertNotIn(
            "raw-provider-field-must-not-be-retained", text + errors.getvalue()
        )
        return code, json.loads(text) if text else None

    def test_replay_preserves_usage_but_is_not_live_evidence(self):
        rc, report = self.replay(self.observation())
        self.assertEqual(rc, 0)
        self.assertEqual(report["evidence"], "offline_canary_replay")
        [row] = report["result"]["results"]
        [receipt] = row["requests"]
        self.assertEqual(receipt["wire_sha256"], self.packet["wire_sha256"])
        self.assertEqual(receipt["status"], "validated")
        self.assertEqual(
            (receipt["provider"], receipt["actual_model"]), ("cloud-ollama", "clef")
        )
        self.assertEqual((receipt["input_tokens"], receipt["output_tokens"]), (123, 0))
        self.assertEqual((receipt["calls"], receipt["transport_retries"]), (1, 0))

    def test_wrong_admitted_line_does_not_score_as_supported_even_if_v6_links_it(self):
        rc, report = self.replay(self.observation("same_at_3"))
        self.assertEqual(rc, 1)
        [row] = report["result"]["results"]
        self.assertEqual(row["pair_scores"]["wrong_witnesses"], 1)
        self.assertEqual(row["pair_scores"]["missed_matches"], 1)
        self.assertEqual(row["link_scores"]["false_links"], len(row["linked"]))
        self.assertEqual(row["link_scores"]["correct_links"], 0)
        self.assertEqual(row["link_scores"]["missed_links"], 1)

    def test_refusal_and_wrong_request_digest_are_not_abstentions_or_live_evidence(
        self,
    ):
        document = self.observation()
        document["answers"]["old0"] = {"type": "refusal"}
        rc, report = self.replay(document)
        self.assertEqual(rc, 2)
        [row] = report["result"]["results"]
        self.assertEqual(row["requests"][0]["status"], "rejected")
        self.assertEqual(row["requests"][0]["calls"], 1)
        self.assertFalse(row["linked"])
        self.assertEqual(row["pair_scores"]["correct_abstentions"], 0)
        self.assertEqual(row["pair_scores"]["unobserved"], 2)
        self.assertEqual(self.replay(self.observation(), wire_sha="0" * 64), (2, None))
