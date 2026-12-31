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


@pytest.mark.parametrize(
    "write", ["{attribute} = replacement", "del {attribute}"], ids=["store", "delete"]
)
@pytest.mark.parametrize(
    ("imports", "attribute", "calls", "affected", "unaffected"),
    [
        pytest.param(
            "import client",
            "client.run",
            "client.run()\nclient.status()",
            "client.run",
            "client.status",
            id="direct",
        ),
        pytest.param(
            "import client as api\nimport client as peer",
            "api.run",
            "peer.run()\npeer.status()",
            "client.run",
            "client.status",
            id="multiple-aliases",
        ),
        pytest.param(
            "import pkg.api.routes\nimport pkg.api_v2",
            "pkg.api",
            "pkg.api.routes.run()\npkg.api_v2.run()",
            "pkg.api.routes.run",
            "pkg.api_v2.run",
            id="nested-parent",
        ),
        pytest.param(
            "from pkg import client as api\nimport pkg.client.routes as routes",
            "api.routes.run",
            "routes.run()\nroutes.status()",
            "pkg.client.routes.run",
            "pkg.client.routes.status",
            id="nested-alias",
        ),
        pytest.param(
            "import pkg.routes\nimport pkg.api as api",
            "pkg.api",
            "api.run()\npkg.routes.run()",
            "pkg.api.run",
            "pkg.routes.run",
            id="dotted-import-root",
        ),
    ],
)
def test_attribute_mutations_disqualify_affected_calls(
    imports, attribute, calls, affected, unaffected, write
):
    source = f"{imports}\n{write.format(attribute=attribute)}\n{calls}\n"
    references = _references(source, {affected, unaffected})
    assert ("call", affected) not in references
    assert references["call", unaffected] == {len(source.splitlines())}
