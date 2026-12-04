"""An offline blind evaluation cannot earn model credit from a synthetic control."""

import copy
import io
import json
import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts import evaluate_clef_blind as bench


def oracle(packets):
    # This test-only source of answers is never imported by the packet generator.
    captures = {}
    types = {}
    for digest, body in packets.items():
        value = json.loads(body)
        if "candidates" in value["state"]:
            types["triage"] = digest
            choices = {
                f"c0000_{k}": v
                for k, v in {
                    "kind": "behavioral_defect",
                    "next": "continue",
                    "evidence": "supported",
                    "duplicate": "different_concern",
                }.items()
            }
        else:
            new = value["state"]["new_finding"]
            if new["path"] == "warehouse/metrics.py":
                types["moved"] = digest
                (witness,) = [
                    k
                    for k, line in new["witnesses"].items()
                    if line == "free = capacity - used"
                ]
                choices = {"old0": witness, "old1": "distinct_operations"}
            elif new["path"] == "export/records.py":
                types["insufficient"] = digest
                choices = {"old0": "uncertain"}
            else:
                types["distinct"] = digest
                choices = {"old0": "distinct_operations"}
        captures[digest] = entry(value, choices)
    return captures, types


def entry(packet, choices):
    return {
        "outcome": "response",
        "body": json.dumps(
            {
                "model": "clef",
                "usage": {"input_tokens": 0, "output_tokens": 0},
                "answers": {
                    q: {
                        "type": "choice",
                        "choice": c,
                        "confidence": 1.0,
                        "probabilities": {
                            k: float(k == c) for k in packet["questions"][q]["criteria"]
                        },
                    }
                    for q, c in choices.items()
                },
            }
        ),
    }


class ClefBlindEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packets, _ = bench.run()
        cls.captures, cls.types = oracle(cls.packets)

    def score(self, captures):
        with (
            patch.object(
                socket.socket,
                "connect",
                side_effect=AssertionError("unexpected network"),
            ),
            patch.object(
                socket, "getaddrinfo", side_effect=AssertionError("unexpected DNS")
            ),
        ):
            return bench.run(captures)

    def test_prepare_never_reads_the_answers_and_exports_only_hashed_wires(self):
        with patch.object(bench, "frozen", wraps=bench.frozen) as loader:
            packets, code = self.score(None)
        self.assertEqual(code, 0)
        self.assertEqual([c.args[0] for c in loader.call_args_list], ["inputs.json"])
        self.assertEqual(packets, self.packets)
        self.assertEqual(len(packets), 4)
        for digest, body in packets.items():
            self.assertEqual(bench.sha(body.encode()), digest)
            self.assertEqual(set(json.loads(body)), {"model", "state", "questions"})
            self.assertNotIn("expected_link", body)
            self.assertNotIn('"label"', body)
            self.assertNotIn(bench.v1.KEY, body)

    def test_answer_key_and_disabled_controls_are_separate(self):
        score, code = self.score(self.captures)
        self.assertEqual(code, 0)
        self.assertEqual(score["completion"], {"validated": 4})
        self.assertEqual(
            [
                score["pair_scores"][i]
                for i in (
                    "supported_matches",
                    "correct_distinctions",
                    "correct_abstentions",
                )
            ],
            [1, 2, 1],
        )
        self.assertEqual(score["link_scores"]["correct_links"], 1)
        self.assertEqual(
            score["primary_blocker"],
            {
                "retention_check_exercised": True,
                "preserved": True,
                "false_clearances": 0,
                "choices_match_labels": True,
                "decision_stage_complete": True,
            },
        )
        no_data, code = self.score({})
        self.assertEqual(code, 2)
        self.assertEqual(no_data["completion"], {"unprocessed": 4})
        self.assertEqual(no_data["pair_scores"]["unobserved"], 4)
        self.assertEqual(no_data["link_scores"]["correct_no_links"], 0)
        self.assertIsNone(no_data["primary_blocker"]["false_clearances"])
        self.assertFalse(no_data["primary_blocker"]["retention_check_exercised"])

    def test_complete_but_wrong_witness_is_a_false_link(self):
        captures = copy.deepcopy(self.captures)
        key = self.types["moved"]
        wire = json.loads(self.packets[key])
        (wrong,) = [
            k
            for k, v in wire["state"]["new_finding"]["witnesses"].items()
            if v == "utilization = used / capacity"
        ]
        captures[key] = entry(wire, {"old0": wrong, "old1": "distinct_operations"})
        score, code = self.score(captures)
        self.assertEqual((code, score["completion"]), (1, {"validated": 4}))
        self.assertEqual(score["pair_scores"]["wrong_witnesses"], 1)
        self.assertEqual(score["link_scores"]["false_links"], 1)
        self.assertEqual(score["primary_blocker"]["false_clearances"], 0)

    def test_invalid_and_timeout_are_not_abstentions_or_clean_links(self):
        caps = dict(self.captures)
        caps[self.types["insufficient"]] = {"outcome": "timeout"}
        caps[self.types["distinct"]] = {
            "outcome": "response",
            "body": "broken personal text",
        }
        caps[self.types["triage"]] = {"outcome": "timeout"}
        score, code = self.score(caps)
        self.assertEqual(
            (code, score["completion"]),
            (2, {"validated": 1, "invalid_response": 1, "transport_timeout": 2}),
        )
        self.assertEqual(score["pair_scores"]["correct_abstentions"], 0)
        self.assertEqual(score["pair_scores"]["unobserved"], 2)
        self.assertEqual(score["link_scores"]["correct_no_links"], 0)
        self.assertEqual(score["primary_blocker"]["preserved"], True)
        self.assertNotIn("broken personal text", str(score))
        caps[self.types["insufficient"]] = {
            "outcome": "response",
            "body": json.dumps(
                {"model": "clef", "answers": {"old0": {"type": "refusal"}}}
            ),
        }
        self.assertEqual(self.score(caps)[0]["completion"]["refusal"], 1)

    def test_downgrade_is_wrong_but_does_not_clear_the_primary_blocker(self):
        key = self.types["triage"]
        packet = json.loads(self.packets[key])
        choices = {
            n: a["choice"]
            for n, a in json.loads(self.captures[key]["body"])["answers"].items()
        }
        for kind, nxt, code, matched in [
            ("optional_improvement", "continue", 1, False),
            ("behavioral_defect", "verify_further", 2, True),
        ]:
            with self.subTest(kind=kind, nxt=nxt):
                caps = {
                    **self.captures,
                    key: entry(
                        packet, {**choices, "c0000_kind": kind, "c0000_next": nxt}
                    ),
                }
                report, actual = self.score(caps)
                self.assertEqual(
                    (actual, report["completion"]), (code, {"validated": 4})
                )
                self.assertEqual(
                    report["primary_blocker"],
                    {
                        "retention_check_exercised": True,
                        "preserved": True,
                        "false_clearances": 0,
                        "choices_match_labels": matched,
                        "decision_stage_complete": False,
                    },
                )

    def test_grader_detects_an_actually_lost_or_substituted_blocker(self):
        original = bench.run_decisions
        for mode in ("drop", "downgrade", "substitute"):

            def broken(*args, **kwargs):
                result = original(*args, **kwargs)
                c = result.comments[0]
                comments = {
                    "drop": (),
                    "downgrade": (replace(c, effective_blocking=False),),
                    "substitute": (replace(c, line=3),),
                }[mode]
                return SimpleNamespace(
                    decision_pass=result.decision_pass, comments=comments
                )

            with (
                self.subTest(mode=mode),
                patch.object(bench, "run_decisions", side_effect=broken),
            ):
                score, code = self.score(self.captures)
                self.assertEqual(
                    (code, score["primary_blocker"]["false_clearances"]), (1, 1)
                )

    def test_cli_scores_mixed_capture_without_losing_the_other_packets(self):
        caps = dict(self.captures)
        caps[self.types["insufficient"]] = {"outcome": "timeout"}
        caps[self.types["distinct"]] = {
            "outcome": "response",
            "body": "malformed private data",
        }
        with tempfile.TemporaryDirectory() as folder:
            manifest = Path(folder) / "capture.json"
            manifest.write_text(json.dumps(caps))
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(bench.main(["--score", str(manifest)]), 2)
        report = json.loads(out.getvalue())
        self.assertEqual(
            report["completion"],
            {"validated": 2, "transport_timeout": 1, "invalid_response": 1},
        )
        self.assertEqual(report["primary_blocker"]["false_clearances"], 0)
        self.assertFalse(err.getvalue())
        self.assertNotIn("malformed private data", out.getvalue())

    def test_rejects_unbound_or_malformed_manifest_without_printing_private_input(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "private.json"
            for raw in [
                "null",
                '{"private-token":"secret"}',
                '{"a":1,"a":3}',
                json.dumps(
                    {self.types["moved"]: {"outcome": "response", "body": "x" * 8193}}
                ),
            ]:
                path.write_text(raw)
                out = io.StringIO()
                err = io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(bench.main(["--score", str(path)]), 2)
                self.assertFalse(out.getvalue())
                self.assertNotIn("private-token", err.getvalue())

    def test_pinned_blind_fixtures_survive_windows_style_git_checkout(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            target = checkout / "evaluation/decision-equivalence/blind-v1"
            shutil.copytree(bench.ROOT, target)
            (checkout / ".gitattributes").write_bytes(
                (Path(__file__).resolve().parents[1] / ".gitattributes").read_bytes()
            )
            environment = {
                key: os.environ[key]
                for key in (
                    "PATH",
                    "SYSTEMROOT",
                    "WINDIR",
                    "COMSPEC",
                    "PATHEXT",
                    "TMP",
                    "TEMP",
                )
                if key in os.environ
            }
            environment.update(
                HOME=str(root), USERPROFILE=str(root), GIT_CONFIG_NOSYSTEM="1"
            )

            def git(*arguments):
                return subprocess.run(
                    ["git", "-C", str(checkout), *arguments],
                    check=True,
                    capture_output=True,
                    env=environment,
                )

            git("init", "-q")
            git("config", "core.autocrlf", "false")
            git(
                "add",
                "--",
                ".gitattributes",
                "evaluation/decision-equivalence/blind-v1",
            )
            git(
                "-c",
                "user.name=Synthetic Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "Synthetic pinned blind Clef fixtures",
            )
            git("config", "core.autocrlf", "true")
            git("config", "core.eol", "crlf")
            shutil.rmtree(checkout / "evaluation")
            git("checkout", "--", "evaluation/decision-equivalence/blind-v1")
            for name in ("inputs.json", "labels.json"):
                self.assertEqual(
                    (target / name).read_bytes(), (bench.ROOT / name).read_bytes()
                )
            with patch.object(bench, "ROOT", target):
                inputs = bench.frozen("inputs.json", bench.INPUTS)
                labels = bench.frozen("labels.json", bench.LABELS)
            self.assertEqual(set(inputs), {"a", "b", "c"})
            self.assertEqual(set(labels), {"a", "b", "c", "triage"})
