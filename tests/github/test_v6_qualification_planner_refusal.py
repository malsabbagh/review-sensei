"""Keep the cold qualification's read-only refusal tied to its actual terminal error."""

import unittest

from tests.qualification.check_v6_cold_issue_comment_qa import (
    confirmed_permission_refusal,
)


class TerminalPlannerRefusal(unittest.TestCase):
    typed = b"review_sensei.errors.ReviewInputError: v6_rescan_permission_unverified"

    def test_real_terminal_exception_with_expected_status(self):
        self.assertTrue(
            confirmed_permission_refusal(
                1, b"prior traceback lines\n" + self.typed + b"\n"
            )
        )

    def test_a_reason_elsewhere_in_stderr_is_not_the_terminal_exception(self):
        for wrong in (
            self.typed + b"\nRuntimeError: unrelated failure\n",
            b'raise refuse("v6_rescan_permission_unverified")\n',
            b"RuntimeError: v6_rescan_permission_unverified\n",
            self.typed + b"_else\n",
            b"",
        ):
            with self.subTest(wrong=wrong):
                self.assertFalse(confirmed_permission_refusal(1, wrong))

    def test_success_interruption_and_unknown_exit_are_not_permission_refusals(self):
        for status in (0, 2, -15, None):
            with self.subTest(status=status):
                self.assertFalse(
                    confirmed_permission_refusal(status, self.typed + b"\n")
                )
