"""Exercise the #816 evidence boundaries even in a shallow CI checkout."""

import io
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from review_sensei.configuration import parse_configuration_text
from review_sensei.errors import ReviewInputError
from tests.qualification import autofix_pilot_oracle as oracle
from tests.qualification import qualify_autofix_pilot as pilot


class BehaviorTests(unittest.TestCase):
    def test_current_parser_requires_an_explicit_decision_model(self):
        lock, check = pilot.frozen_inputs()
        # The frozen control is independent of the removed executable default.
        case = oracle.CONTROL
        self.assertEqual(
            pilot.observe(pilot.ROOT, check, case, lock["subjects"]["corrected"][case])[
                "verdict"
            ],
            "pass",
        )
        route = (
            "schema: 1\nrouting:\n  default_profile: cloud-ollama\n"
            "decision:\n  enabled: true\n  allow_remote: true\n"
        )
        with self.assertRaisesRegex(ReviewInputError, "set routing.decision.model"):
            parse_configuration_text(route)
        current = parse_configuration_text(route + "  model: clef\n")
        self.assertEqual(current.decision.model, "clef")
        self.assertEqual(current.line_of("decision.model"), 7)
        self.assertEqual(current.line_of("decision.api_key_env"), 3)

    def test_only_complete_absence_is_the_original_defect(self):
        def damaged(text):
            # Exercise the frozen historical oracle with a deliberate test
            # double. The current parser is tested separately above and does
            # not provide the historical model default.
            original = text
            derived_model = "model:" not in original
            if derived_model:
                indent = next(
                    line.rsplit("enabled", 1)[0]
                    for line in original.splitlines()
                    if "enabled: true" in line
                )
                model = "clef" if "cloud-ollama" in original else "qwen3.5:4b"
                text += f"{indent}model: {model}\n"
            cfg = parse_configuration_text(text)

            def is_declared(field):
                return not (
                    derived_model and field == "decision.model"
                ) and cfg.is_declared(field)

            def origin(field):
                return (
                    cfg.line_of("decision.api_key_env")
                    or next(
                        line_number
                        for line_number, value in enumerate(original.splitlines(), 1)
                        if value.strip().startswith(("profile:", "default_profile:"))
                    )
                    if derived_model and field == "decision.model"
                    else cfg.line_of(field)
                )

            def line(field):
                if is_declared(field):
                    return 1 if problem == "explicit" else origin(field)
                if problem == "local" and not cfg.decision.api_key_env:
                    return 3
                if (
                    problem == "missing"
                    or problem == "partial"
                    and field == "decision.model"
                ):
                    return None
                if problem == "hardcoded" and origin(field) is not None:
                    return (
                        4
                        if "decision:\n    profile" in text
                        or "decision:\n        profile" in text
                        else 3
                    )
                return origin(field)

            return SimpleNamespace(
                decision=cfg.decision,
                line_of=line,
                is_declared=lambda path: problem == "declared" or is_declared(path),
            )

        problem = "missing"
        self.assertEqual(oracle.check_locations(damaged), (1, "derived_lines_absent"))
        problem = "hardcoded"
        self.assertEqual(
            oracle.check_locations(damaged), (2, "shifted_selector_incorrect")
        )
        for problem in ("explicit", "partial", "declared", "local"):
            with self.subTest(problem=problem), self.assertRaises(ValueError):
                oracle.check_locations(damaged)

    def test_control_requires_both_precise_rejections(self):
        for omitted in (True, False):
            for unrelated in (True, False):

                def damaged(text):
                    if ("enabled: false" not in text) == omitted:
                        if unrelated:
                            raise ReviewInputError("unrelated")
                        return None
                    return parse_configuration_text(text)

                with (
                    self.subTest(omitted=omitted, unrelated=unrelated),
                    self.assertRaises(ValueError),
                ):
                    oracle.check_disabled(damaged, ReviewInputError)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.lock, self.check = pilot.frozen_inputs()
        self.subjects = self.lock["subjects"]

    def test_finding_instance_is_distinct_even_with_a_shared_concern(self):
        instances = self.lock["findings"]
        self.assertNotEqual(
            instances[oracle.DEFECT]["instance"], instances[oracle.CONTROL]["instance"]
        )
        for key, finding in instances.items():
            self.assertEqual(len(finding["instance"]), 64)
            self.assertEqual(key, "RS-" + finding["instance"][:6].upper())

    def test_changed_oracle_or_fixture_stops_before_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "changed"
            for attr in ("FIXTURE", "ORACLE"):
                path.write_bytes(getattr(pilot, attr).read_bytes() + b"\n")
                with self.subTest(attr=attr), patch.object(pilot, attr, path):
                    with self.assertRaisesRegex(pilot.Hold, attr.lower() + "_changed"):
                        pilot.qualify()

    def test_wrong_environment_tree_or_source_stops_before_execution(self):
        with patch.object(pilot.importlib.metadata, "version", return_value="0"):
            with self.assertRaisesRegex(pilot.Hold, "unqualified_environment"):
                pilot.qualify()
        with patch.object(pilot, "git", return_value=b"other"):
            with self.assertRaisesRegex(pilot.Hold, "wrong_tree"):
                pilot.sources(self.subjects["original"])
        with patch.object(pilot, "observe") as probe:
            with self.assertRaisesRegex(pilot.Hold, "source_changed"):
                pilot.run_subject(
                    self.lock, "original", {pilot.CONFIG: b"changed"}, self.check
                )
            probe.assert_not_called()

    def test_bound_child_output_and_minimal_environment(self):
        expected = self.subjects["original"][oracle.DEFECT]
        row = dict(case=oracle.DEFECT, reason=expected, verdict="defect")
        good = pilot.compact(row) + os.linesep.encode()
        for code, data, err in [
            (0, good, b""),
            (1, good, b"warning"),
            (1, good + good, b""),
            (1, good.replace(oracle.DEFECT.encode(), oracle.CONTROL.encode()), b""),
            (1, good.replace(b"defect", b"pass"), b""),
            (1, b"Traceback", b""),
        ]:
            child = SimpleNamespace(returncode=code, stdout=data, stderr=err)
            with (
                self.subTest(code=code, data=data),
                patch.object(pilot.subprocess, "run", return_value=child) as run,
            ):
                with self.assertRaisesRegex(pilot.Hold, "unexpected_result"):
                    pilot.observe(pilot.ROOT, self.check, oracle.DEFECT, expected)
                self.assertEqual(
                    set(run.call_args.kwargs["env"]),
                    {"HOME", "PATH"} | set(pilot.SYSTEM_ENV),
                )

    def test_scope_is_independent_of_behavior(self):
        allowed = self.lock["allowed_paths"]
        extra = [pilot.CONFIG, "tests/core/test_role_routing_config.py"]
        changed = ("\0".join(allowed + extra) + "\0").encode()
        with patch.object(pilot, "git", return_value=changed):
            self.assertEqual(pilot.reference_scope(self.subjects, allowed), extra)
        for other in (
            b"",
            changed[:-1],
            changed.split(b"\0", 1)[1],
            changed + b"another\0",
        ):
            with patch.object(pilot, "git", return_value=other):
                with self.assertRaisesRegex(pilot.Hold, "unexpected_scope"):
                    pilot.reference_scope(self.subjects, allowed)

    def test_saved_report_must_match_independent_replay_byte_for_byte(self):
        report = {
            "original": self.subjects["original"],
            "corrected": self.subjects["corrected"],
        }
        swapped = {"original": report["corrected"], "corrected": report["original"]}
        good = pilot.compact(report) + b"\n"
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(pilot, "qualify", return_value=report),
        ):
            path = Path(folder) / "report.json"
            for altered in (pilot.compact(swapped) + b"\n", good[:-1], good + b"extra"):
                path.write_bytes(altered)
                with patch("sys.stderr", new_callable=io.StringIO) as errors:
                    self.assertEqual(pilot.main(["--verify", str(path)]), 2)
                    self.assertEqual(errors.getvalue(), "held: report_mismatch\n")

    def test_missing_local_history_is_a_hold(self):
        with patch.object(
            pilot,
            "qualify",
            side_effect=pilot.subprocess.CalledProcessError(128, "git"),
        ):
            with patch("sys.stderr", new_callable=io.StringIO) as errors:
                self.assertEqual(pilot.main([]), 2)
                self.assertEqual(errors.getvalue(), "held: local_inputs_unavailable\n")
