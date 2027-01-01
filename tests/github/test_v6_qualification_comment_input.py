"""The installed QA harness must distinguish mixed events from unrelated failures."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.qualification import check_v6_comment_event_shape_qa as shape
from tests.qualification import v6_cold_qa_observer as observer
from tests.qualification import v6_qualification_transport as transport


class CommentQualificationInput(unittest.TestCase):
    def test_pinned_cold_helpers_load_without_running_their_cli(self):
        calls = []
        seen = sys.getprofile()

        def trace(frame, event, arg):
            if event == "call" and frame.f_code.co_filename == str(shape.OLD):
                calls.append((frame.f_code.co_name, frame.f_globals.get("__name__")))

        try:
            sys.setprofile(trace)
            with patch.object(sys, "argv", []):
                helpers = shape.load_cold_helpers()
        finally:
            sys.setprofile(seen)
        self.assertEqual(calls.count(("<module>", "_pinned_cold_qa")), 1)
        self.assertTrue(all(name == "_pinned_cold_qa" for _, name in calls))
        self.assertFalse({"bind", "check", "native_effect"} & {fn for fn, _ in calls})
        self.assertEqual(helpers["__name__"], "_pinned_cold_qa")
        self.assertTrue(callable(helpers["bind"]))

    def test_observed_entry_requires_unique_pinned_arguments(self):
        entry = ["review-sensei-github", "v6-run"]
        verdict = "--require-published-verdict"
        event = ["--event", "issue_comment"]
        head = ["--head-sha", "a" * 40]
        args = [*head, *event, "--analyze-fresh-pr", verdict, "--outcome", "out.json"]
        self.assertEqual(
            observer._entry_fields(entry + args),
            {"--event": "issue_comment", "--head-sha": "a" * 40},
        )
        invalid = [
            [],
            entry[:1],
            [entry[0], "plan", *args],
            entry + head + event,
            entry + args + [verdict],
        ]
        for (flag, value), other in ((head, event), (event, head)):
            prefix = entry + [verdict] + other
            invalid.extend(
                [
                    prefix,
                    prefix + [flag],
                    prefix + [flag, ""],
                    prefix + [flag, "--outcome"],
                    prefix + [flag, value, flag, value],
                    prefix + [flag, value, f"{flag}=other"],
                ]
            )
        for argv in invalid:
            with (
                self.subTest(argv=argv),
                self.assertRaisesRegex(ValueError, "^not the pinned v6 entry$"),
            ):
                observer._entry_fields(argv)

    def test_real_typed_rejection_is_bound_to_the_rejected_action_not_wording(self):
        with self.assertRaises(ValueError) as raised:
            transport._resolve_event_action("opened", shape.COMMENT)
        error = raised.exception
        forged = ValueError(*error.args)
        self.assertFalse(
            shape.mixed_action_rejection(
                forged, "opened", transport.MixedIssueCommentAction
            )
        )
        self.assertFalse(
            shape.mixed_action_rejection(
                error, "closed", transport.MixedIssueCommentAction
            )
        )
        error.args = ("different human-readable explanation",)
        self.assertTrue(
            shape.mixed_action_rejection(
                error, "opened", transport.MixedIssueCommentAction
            )
        )
        self.assertEqual(
            transport._resolve_event_action("created", shape.COMMENT), "created"
        )

    def test_pull_requests_accept_only_the_workflow_actions(self):
        self.assertEqual(transport._resolve_event_action(None, None), "synchronize")
        for action in ("opened", "reopened", "synchronize", "ready_for_review"):
            self.assertEqual(transport._resolve_event_action(action, None), action)
        for action in ("created", "closed", "unknown", "", []):
            with self.subTest(action=action), self.assertRaises(ValueError):
                transport._resolve_event_action(action, None)

    def test_offline_guard_covers_imports_and_incomplete_open_events(self):
        with patch.object(shape, "ACTIVE", None), self.assertRaises(shape.Blocked):
            shape.observe("socket.__new__", ())
        for args in ((), ("file", "r"), ("file", None, None)):
            with (
                self.subTest(args=args),
                patch.object(shape, "ACTIVE", ("/synthetic", [])),
                self.assertRaises(shape.Blocked),
            ):
                shape.observe("open", args)

    def test_negative_oracle_blocks_a_real_unrelated_file_write_before_it_happens(self):
        # Python audit hooks last for the life of the interpreter. Register a
        # local hook for only this case, never modify auditing in the test runner.
        import subprocess

        script = """
import os,sys
from pathlib import Path
from tests.qualification import check_v6_comment_event_shape_qa as q
remote, outsider=map(Path,sys.argv[1:])
sys.addaudithook(q.observe)
def early_write(**kwargs):
    outsider.write_text('must not appear')
    raise ValueError('not a valid mixed-event rejection')
try:
    q.invalid(early_write,{},remote,'opened')
except ValueError as exc:
    if str(exc) != 'mixed issue_comment/opened reached filesystem mutation before rejection' or outsider.exists(): sys.exit(2)
else: sys.exit(3)
"""
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    script,
                    str(parent / "remote"),
                    str(parent / "outside.txt"),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_reading_unrelated_files_or_import_directories_is_not_a_mutation(self):
        with patch.object(shape, "ACTIVE", ("/synthetic/nonexistent", [])):
            shape.observe("open", ("/elsewhere/readable", "r", os.O_RDONLY))
            shape.observe("open", ("/elsewhere/readable", None, os.O_RDONLY))
            shape.observe("os.listdir", ("/elsewhere",))
            shape.observe("os.scandir", ("/elsewhere",))
            self.assertEqual(shape.ACTIVE[1], [])
