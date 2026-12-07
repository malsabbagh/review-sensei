"""Run v2 decision and policy contracts from both installed wheels."""

import sys
from pathlib import Path

_TESTS_ROOT = Path(__file__).resolve().parents[1]
if str(_TESTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_TESTS_ROOT))

from packaging_guard import assert_distribution_import  # noqa: E402

assert_distribution_import()

from test_decision_disproven_witness import ClaimProofTests  # noqa: E402, F401
from test_decision_exception_flow import IntegratedDecisionTests  # noqa: E402, F401
from test_decision_optional_abstention import (  # noqa: E402, F401
    OptionalAndDispatchTests,
)
from test_review_exception_policy import (  # noqa: E402, F401
    PublicPlanCommands,
    ReviewExceptionPolicyTests,
)
