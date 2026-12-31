"""Local import evidence must already be available at the cited call."""

import pytest

from review_sensei.architecture_audit.impact import _references


@pytest.mark.parametrize(
    ("source", "target", "lines"),
    [
        (
            "try:\n    api.run()\nexcept NameError:\n    pass\n"
            "import client as api\napi.run()\n",
            "client.run",
            {6},
        ),
        ("api.run(); import client as api\n", "client.run", set()),
        ("import client as api; api.run()\n", "client.run", {1}),
        ("from client import run as go\ngo()\n", "client.run", {2}),
        (
            "import pkg.routes\npkg.api.run()\nimport pkg.api\n"
            "def invoke():\n    return pkg.api.run()\n",
            "pkg.api.run",
            {5},
        ),
        (
            "def invoke():\n    return api.run()\nimport client as api\n",
            "client.run",
            set(),
        ),
        (
            "import client as api\napi.run()\nimport client as api\napi.run()\n",
            "client.run",
            {2, 4},
        ),
    ],
)
def test_calls_require_a_preceding_qualified_import(source, target, lines):
    assert _references(source, {target}).get(("call", target), set()) == lines
