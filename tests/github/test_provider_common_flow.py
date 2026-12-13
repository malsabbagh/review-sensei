"""Run identical real-adapter engine journeys in the checkout lane."""

import ast
import unittest
from pathlib import Path

try:
    import provider_common_flow_contract as contract
except ModuleNotFoundError:
    from tests.support import provider_common_flow_contract as contract


def load_tests(loader, tests, pattern):
    suite = contract.load_common_flow_tests(loader)
    suite.addTests(loader.loadTestsFromTestCase(ProviderDispatchSiteTests))
    return suite


class ProviderDispatchSiteTests(unittest.TestCase):
    def test_model_dispatch_is_owned_by_request_packing(self):
        root = Path(__file__).resolve().parents[2]
        # Exact non-model call sites and the forwarding wrapper's documented seam.
        allowed = {
            ("request_packing.py", "provider", "complete"),
            ("request_packing.py", "provider", "evaluate"),
            ("evaluation.py", "self._provider", "complete"),
            ("reply_finalization_plan.py", "refreshed", "evaluate"),
            ("event_routing_contract.py", "eligibility", "evaluate"),
            ("human_file_review.py", "self", "evaluate"),
            ("application.py", "ReviewCheckPublisher(http=http)", "complete"),
            ("publication.py", "eligibility", "evaluate"),
            ("publication.py", "adjusted", "evaluate"),
            ("publication.py", "ReviewCheckPublisher(http=self.http)", "complete"),
            ("publication.py", "self.checks", "complete"),
        }
        sources = (
            root / "src/review_sensei",
            root / "packages/python/review-sensei-github/src/review_sensei_github",
        )
        unknown = []
        for source in sources:
            for path in source.rglob("*.py"):
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                    if not isinstance(node, ast.Call) or not isinstance(
                        node.func, ast.Attribute
                    ):
                        continue
                    if node.func.attr not in {"complete", "evaluate"}:
                        continue
                    site = (path.name, ast.unparse(node.func.value), node.func.attr)
                    if site not in allowed:
                        unknown.append(site)
        self.assertEqual(unknown, [])
