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
        ("import client as api\nalias = api\nalias.run()\n", "client.run", set()),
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
        pytest.param(
            "import client as api\nalias = api",
            "alias.run",
            "api.run()\napi.status()",
            "client.run",
            "client.status",
            id="assigned-module",
        ),
        pytest.param(
            "from pkg import client as api\nfirst = alias = api",
            "alias.run",
            "api.run()\napi.status()",
            "pkg.client.run",
            "pkg.client.status",
            id="chained-assignment",
        ),
        pytest.param(
            "from pkg import client as api\nfirst = api\nalias = first",
            "alias.run",
            "api.run()\napi.status()",
            "pkg.client.run",
            "pkg.client.status",
            id="alias-of-alias",
        ),
        pytest.param(
            "import pkg.client.routes\nimport pkg.client.other\nclient = pkg.client",
            "client.routes",
            "pkg.client.routes.run()\npkg.client.other.run()",
            "pkg.client.routes.run",
            "pkg.client.other.run",
            id="qualified-assignment-to-parent",
        ),
        pytest.param(
            "from pkg import client as api\nroutes: object = api.routes",
            "routes.run",
            "api.routes.run()\napi.routes.status()",
            "pkg.client.routes.run",
            "pkg.client.routes.status",
            id="annotated-qualified-assignment",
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
