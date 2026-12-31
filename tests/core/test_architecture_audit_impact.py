"""Local import evidence must already be available at the cited call."""

import sys

import pytest

from review_sensei.architecture_audit import impact
from review_sensei.architecture_audit.contract import digest
from review_sensei.architecture_audit.impact import _references
from tests.support.synthetic_knowledge import commit, encode, fact, init, projection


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
        ("import client as api\npublish(api.run())\n", "client.run", {2}),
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
        pytest.param(
            "import client as api\n(alias := api).run()\napi.run()\n",
            "client.run",
            {3},
            id="named-expression-call",
        ),
    ],
)
def test_calls_require_a_preceding_qualified_import(source, target, lines):
    assert _references(source, {target}).get(("call", target), set()) == lines


def test_call_matching_with_many_imports_sharing_one_root():
    width = 800
    imported = f"pkg.unit{width - 1}.run"
    missing = f"pkg.unit{width}.run"
    source = (
        "".join(f"import pkg.unit{i}\n" for i in range(width))
        + f"{missing}()\n"
        + f"{imported}()\n" * width
    )
    assert len(source.encode()) < impact.MAX_LEAD_BLOB_BYTES
    assert _references(source, {imported, missing}) == {
        ("call", imported): set(range(width + 2, 2 * width + 2)),
    }


@pytest.mark.parametrize("invalid", ["return", "break", "nonlocal missing"])
def test_compiler_invalid_sources_cannot_corroborate_citations(invalid):
    source = "import client as api\napi.run()\n"
    targets = {"client", "client.run"}
    assert _references(
        source + "raise RuntimeError('must not execute')\n", targets
    ) == {
        ("import", "client"): {1},
        ("call", "client.run"): {2},
    }
    assert _references(source + invalid + "\n", targets) == {}


@pytest.mark.parametrize(
    "write",
    [
        pytest.param("{attribute} = replacement", id="store"),
        pytest.param("del {attribute}", id="delete"),
        pytest.param(
            "{receiver}.__dict__[{member!r}] = replacement", id="namespace-store"
        ),
        pytest.param("del {receiver}.__dict__[{member!r}]", id="namespace-delete"),
        pytest.param("setattr({receiver}, {member!r}, replacement)", id="setattr"),
        pytest.param("delattr({receiver}, {member!r})", id="delattr"),
    ],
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
            "import client as api\nif (alias := api):\n    pass",
            "alias.run",
            "api.run()\napi.status()",
            "client.run",
            "client.status",
            id="named-expression-binding",
        ),
        pytest.param(
            "import client as api\nalias: object = (routes := (root := api).routes)",
            "alias.run",
            "api.routes.run()\napi.routes.status()",
            "client.routes.run",
            "client.routes.status",
            id="named-expression-nested-and-annotated",
        ),
        pytest.param(
            "import client as api\n[alias] = [(routes := api.routes)]",
            "alias.run",
            "api.routes.run()\napi.routes.status()",
            "client.routes.run",
            "client.routes.status",
            id="named-expression-unpack",
        ),
        pytest.param(
            "import client as api",
            "(alias := api.routes).run",
            "api.routes.run()\napi.routes.status()",
            "client.routes.run",
            "client.routes.status",
            id="named-expression-receiver",
        ),
        pytest.param(
            "import client as api\nalias, = (api,)",
            "alias.run",
            "api.run()\napi.status()",
            "client.run",
            "client.status",
            id="tuple-unpacking",
        ),
        pytest.param(
            "import client as api\n[alias, [health]] = [api.routes, [api.health]]",
            "alias.run",
            "api.routes.run()\napi.health.run()",
            "client.routes.run",
            "client.health.run",
            id="nested-list-unpacking",
        ),
        pytest.param(
            "import client as api\n(first,) = [alias] = (api.routes,)\nfinal = first",
            "final.run",
            "api.routes.run()\napi.routes.status()",
            "client.routes.run",
            "client.routes.status",
            id="chained-unpacking",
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
    receiver, _, member = attribute.rpartition(".")
    mutation = write.format(attribute=attribute, receiver=receiver, member=member)
    source = f"{imports}\n{mutation}\n{calls}\n"
    references = _references(source, {affected, unaffected})
    assert ("call", affected) not in references
    assert references["call", unaffected] == {len(source.splitlines())}


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param("for alias in (api,):\n    alias.run = replacement", id="tuple"),
        pytest.param(
            "for alias, marker in [(api, None)]:\n    del alias.run", id="unpacking"
        ),
        pytest.param(
            "[setattr(alias, 'run', replacement) for alias in [api]]",
            id="comprehension",
        ),
        pytest.param(
            "items = [api]\nfor alias in items:\n    alias.run = replacement",
            id="opaque-iterator",
        ),
    ],
)
def test_loop_aliases_do_not_corroborate_replaced_calls(mutation):
    source = (
        f"import client as api\nimport separate as peer\n{mutation}\n"
        "api.run()\npeer.run()\n"
    )
    assert _references(source, {"client", "client.run", "separate.run"}) == {
        ("import", "client"): {1},
        ("call", "separate.run"): {len(source.splitlines())},
    }


@pytest.mark.parametrize(
    "mutation",
    [
        "match api.routes:\n    case alias:\n        alias.run = replacement",
        "match (api.routes,):\n    case (alias,):\n        alias.run = replacement",
    ],
    ids=["subject", "opaque-pattern"],
)
def test_match_captures_withhold_calls_only_for_mutated_source(mutation):
    source = (
        f"import client as api\nimport separate as peer\n{mutation}\n"
        "api.routes.run()\napi.status()\npeer.run()\n"
    )
    last = len(source.splitlines())
    assert _references(
        source, {"client", "client.routes.run", "client.status", "separate.run"}
    ) == {
        ("import", "client"): {1},
        ("call", "client.status"): {last - 1},
        ("call", "separate.run"): {last},
    }


@pytest.mark.parametrize(
    "parameters",
    ["module=api.routes", "module=api.routes, /", "*, module=api.routes"],
    ids=["positional", "positional-only", "keyword-only"],
)
def test_mutated_default_withholds_calls_only_for_affected_receiver(parameters):
    source = (
        "import client as api\nimport other as peer\n"
        f"def patch({parameters}):\n    module.run = replacement\n"
        "patch()\napi.routes.run()\napi.routes.status()\npeer.run()\n"
    )
    assert _references(
        source, {"client", "client.routes.run", "client.routes.status", "other.run"}
    ) == {
        ("import", "client"): {1},
        ("call", "client.routes.status"): {7},
        ("call", "other.run"): {8},
    }


@pytest.mark.parametrize(
    "invocation",
    [
        "replace(api.routes)",
        "replace(module=api.routes)",
        "replace(*[api.routes])",
        "replace(**{'module': api.routes})",
        "alias, = replace(api.routes)",
        "bundle = replace(api.routes)",
    ],
)
def test_local_helper_arguments_withhold_call_support_only_for_escaped_subtree(
    invocation,
):
    source = (
        "import client as api\nimport peer\n"
        "def replace(module):\n    module.run = replacement\n"
        f"{invocation}\n"
        "api.routes.run()\napi.status()\npeer.run()\n"
    )
    assert _references(
        source, {"client", "client.routes.run", "client.status", "peer.run"}
    ) == {
        ("import", "client"): {1},
        ("call", "client.status"): {7},
        ("call", "peer.run"): {8},
    }


@pytest.mark.parametrize(
    "mutation",
    [
        "setattr(routes, name, replacement)",
        "delattr(routes, name)",
        "setattr(routes, *arguments)",
        "routes.__dict__[name] = replacement",
        "del routes.__dict__[name]",
        pytest.param("del vars(routes)[name]", id="vars-dynamic-delete"),
    ],
)
def test_dynamic_attribute_mutation_withholds_only_the_receiver_subtree(mutation):
    source = (
        "import client as api\nroutes = api.routes\n"
        f"{mutation}\napi.routes.run()\napi.routes.status()\napi.status()\n"
    )
    targets = {"client.routes.run", "client.routes.status", "client.status", "client"}
    assert _references(source, targets) == {
        ("import", "client"): {1},
        ("call", "client.status"): {6},
    }


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param("routes.__dict__.update(run=replacement)", id="method"),
        pytest.param(
            "change = routes.__dict__.update\nchange(run=replacement)",
            id="method-alias",
        ),
        pytest.param(
            "namespace = routes.__dict__\nnamespace['run'] = replacement",
            id="mapping-alias",
        ),
        pytest.param("change(routes.__dict__)", id="mapping-argument"),
        pytest.param("vars(routes).update(run=replacement)", id="vars-method"),
        pytest.param(
            "namespace = vars(routes)\nnamespace['run'] = replacement",
            id="vars-mapping-alias",
        ),
        pytest.param(
            "change((other := routes).__dict__)", id="named-expression-receiver"
        ),
    ],
)
def test_ambiguous_namespace_use_withholds_calls_only_for_affected_aliases(mutation):
    source = (
        "import client as api\n"
        "import client.routes as same_routes\n"
        "import peer as independent\n"
        "routes = api.routes\n"
        f"{mutation}\n"
        "api.routes.run()\n"
        "same_routes.status()\n"
        "api.status()\n"
        "independent.run()\n"
    )
    end = len(source.splitlines())
    targets = {
        "client",
        "client.routes.run",
        "client.routes.status",
        "client.status",
        "peer.run",
    }
    assert _references(source, targets) == {
        ("import", "client"): {1},
        ("call", "client.status"): {end - 1},
        ("call", "peer.run"): {end},
    }


@pytest.mark.parametrize("key", ["'routes'", "member"])
def test_namespace_member_alias_withholds_calls_only_when_mutated(key):
    prefix = f"import client as api\nimport independent\nalias = api.__dict__[{key}]\n"
    calls = "api.routes.run()\napi.routes.status()\napi.status()\nindependent.run()\n"
    targets = {
        "client",
        "client.routes.run",
        "client.routes.status",
        "client.status",
        "independent.run",
    }
    assert set(_references(prefix + calls, targets)) == {
        ("import", "client"),
        ("call", "client.routes.run"),
        ("call", "client.routes.status"),
        ("call", "client.status"),
        ("call", "independent.run"),
    }
    expected = {("import", "client"), ("call", "independent.run")}
    if key == "'routes'":
        expected.update({("call", "client.routes.status"), ("call", "client.status")})
    for mutation in (
        "alias.run = replacement",
        f"api.__dict__[{key}].run = replacement",
        f"del api.__dict__[{key}].run",
        f"vars(api)[{key}].run = replacement",
        f"del vars(api)[{key}].run",
    ):
        assert set(_references(prefix + mutation + "\n" + calls, targets)) == expected


@pytest.mark.parametrize("namespace", ["api.__dict__", "vars(api)"])
def test_namespace_reads_and_nonattribute_keys_keep_call_support(namespace):
    source = (
        "import client as api\n"
        f"original = {namespace}['run']\n"
        f"{namespace}['routes.run'] = replacement\n"
        "api.routes[key] = replacement\n"
        "api.run()\napi.routes.run()\n"
    )
    targets = {"client.run", "client.routes.run"}
    assert _references(source, targets) == {
        ("call", "client.run"): {5},
        ("call", "client.routes.run"): {6},
    }


@pytest.mark.parametrize(
    "assignment",
    [
        "alias, = ((api.routes,) if flag else ())",
        "[alias, *rest] = [*api.routes]",
        "bundle = [api.routes]\nalias, = bundle",
        "(bundle := [api.routes])\nalias, = bundle",
        "bundle = {'routes': [api.routes]}\nalias, = bundle['routes']",
    ],
)
def test_unresolved_unpacking_withholds_calls_only_for_mutated_sources(assignment):
    prefix = f"import client as api\nimport peer\n{assignment}\n"
    calls = "api.routes.run()\napi.routes.status()\napi.status()\npeer.run()\n"
    targets = {
        "client",
        "client.routes.run",
        "client.routes.status",
        "client.status",
        "peer.run",
    }
    assert set(_references(prefix + "peer.other = replacement\n" + calls, targets)) == {
        ("import", "client"),
        ("call", "client.routes.run"),
        ("call", "client.routes.status"),
        ("call", "client.status"),
        ("call", "peer.run"),
    }
    assert set(
        _references(
            prefix + "final = alias\nfinal.run = replacement\n" + calls, targets
        )
    ) == {
        ("import", "client"),
        ("call", "client.status"),
        ("call", "peer.run"),
    }


@pytest.mark.parametrize(
    ("assignment", "mutation", "keeps_root_call"),
    [
        ("alias = [api][0]", "alias.run = replacement", False),
        (
            "bundle = {'routes': api.routes}\nalias = bundle['routes']\nfinal = alias",
            "del final.run",
            True,
        ),
        (
            "alias: object = (api.routes,)[0]",
            "alias.__dict__['run'] = replacement",
            True,
        ),
    ],
)
def test_opaque_assignment_withholds_calls_only_for_mutated_sources(
    assignment, mutation, keeps_root_call
):
    prefix = f"import client as api\nimport peer\n{assignment}\n"
    calls = "api.run()\napi.routes.run()\npeer.run()\n"
    targets = {"client", "client.run", "client.routes.run", "peer.run"}
    assert set(_references(prefix + "peer.other = replacement\n" + calls, targets)) == {
        ("import", "client"),
        ("call", "client.run"),
        ("call", "client.routes.run"),
        ("call", "peer.run"),
    }
    expected = {("import", "client"), ("call", "peer.run")}
    if keeps_root_call:
        expected.add(("call", "client.run"))
    assert set(_references(prefix + mutation + "\n" + calls, targets)) == expected


@pytest.mark.parametrize(
    "mutation",
    (
        "refs[0].run = replacement",
        "del refs[0].run",
        "refs[index].routes.run = replacement",
    ),
)
def test_indexed_receiver_mutation_withholds_only_possible_aliases(mutation):
    prefix = "import client as api\nimport peer\nrefs = [api]\n"
    calls = "api.run()\npeer.run()\n"
    targets = {"client.run", "peer.run"}
    assert _references(prefix + "original = refs[0].run\n" + calls, targets) == {
        ("call", "client.run"): {5},
        ("call", "peer.run"): {6},
    }
    assert _references(prefix + mutation + "\n" + calls, targets) == {
        ("call", "peer.run"): {6},
    }


@pytest.mark.parametrize(
    ("operation", "keeps_client_call"),
    [
        ("alias.run = replacement", False),
        ("del alias.run", False),
        ("original = alias.run", True),
    ],
)
def test_augmented_name_assignment_tracks_indexed_aliases(operation, keeps_client_call):
    source = (
        "import client as api\nimport peer\nrefs = []\nrefs += [api]\n"
        f"alias = refs[0]\n{operation}\napi.run()\npeer.run()\n"
    )
    expected = {("call", "peer.run"): {8}}
    if keeps_client_call:
        expected["call", "client.run"] = {7}
    assert _references(source, {"client.run", "peer.run"}) == expected


@pytest.mark.parametrize(
    ("operation", "keeps_run"),
    [
        ("get_api().run = replacement", False),
        ("del get_api().run", False),
        ("receiver = get_api()\nreceiver.run = replacement", False),
        ("setattr(get_api(), 'run', replacement)", False),
        ("get_api().__dict__['run'] = replacement", False),
        ("original = get_api().run", True),
    ],
)
def test_returned_receiver_mutation_withholds_only_the_affected_call(
    operation, keeps_run
):
    source = (
        "import client as api\nimport peer\ndef get_api(): return api\n"
        f"{operation}\napi.run()\napi.status()\npeer.run()\n"
    )
    line = len(source.splitlines())
    expected = {("call", "client.status"): {line - 1}, ("call", "peer.run"): {line}}
    if keeps_run:
        expected["call", "client.run"] = {line - 2}
    assert _references(source, {"client.run", "client.status", "peer.run"}) == expected


@pytest.mark.parametrize(
    ("stored", "mutation"),
    [
        ("refs['module'] = api", "alias = refs['module']\nalias.run = replacement"),
        ("refs['module']: object = api", "refs['module'].run = replacement"),
        ("refs['module'], side = (api, None)", "refs['module'].run = replacement"),
        ("holder.module = api", "holder.module.run = replacement"),
        ("holder.module: object = api", "holder.module.run = replacement"),
        ("holder.module, side = (api, None)", "holder.module.run = replacement"),
        (
            "holder.module = []\nholder.module += [api]",
            "holder.module[0].run = replacement",
        ),
    ],
)
def test_object_store_withholds_call_support_for_escaped_receiver(stored, mutation):
    source = (
        "import client as api\nimport peer\nfrom types import SimpleNamespace\n"
        f"refs = {{}}\nholder = SimpleNamespace()\n{stored}\n{mutation}\n"
        "api.run()\npeer.run()\n"
    )
    assert _references(source, {"client", "client.run", "peer.run"}) == {
        ("import", "client"): {1},
        ("call", "peer.run"): {len(source.splitlines())},
    }


def test_returned_receiver_escape_withholds_module_and_keeps_peer():
    source = (
        "import client as api\n"
        "import peer\n"
        "def get_api(): return api\n"
        "patch(get_api())\n"
        "api.run()\n"
        "api.status()\n"
        "peer.run()\n"
    )
    assert _references(source, {"client.run", "client.status", "peer.run"}) == {
        ("call", "peer.run"): {7},
    }


def test_member_import_withheld_after_attribute_mutation():
    source = (
        "import client as api\n"
        "api.run = replacement\n"
        "from client import run\n"
        "from client import status\n"
    )
    assert _references(source, {"client.run", "client.status"}) == {
        ("import", "client.status"): {4},
    }


def test_wide_unresolved_unpacking_keeps_independent_call_support():
    width = 100
    destinations = ", ".join(f"alias_{i}" for i in range(width))
    values = ", ".join(f"source_{i}" for i in range(width))
    source = (
        "import client as api\n"
        f"{destinations} = pick(api.routes, {values})\n"
        "alias_0.run = replacement\napi.routes.run()\napi.status()\n"
    )
    assert width**2 > impact.MAX_LEAD_AST_NODES
    assert _references(source, {"client.routes.run", "client.status"}) == {
        ("call", "client.status"): {5},
    }


def test_imported_builtin_mutators_and_literal_dotted_attribute():
    source = (
        "import client as api\nimport builtins as tools\n"
        "from builtins import delattr as remove\n"
        "tools.setattr(api, 'run', replacement)\nremove(api.routes, 'status')\n"
        "setattr(api, 'routes.go', replacement)\n"
        "api.run()\napi.routes.status()\napi.routes.go()\n"
    )
    targets = {"client.run", "client.routes.status", "client.routes.go"}
    assert _references(source, targets) == {("call", "client.routes.go"): {9}}


@pytest.mark.parametrize(
    ("bindings", "mutation"),
    [
        ("change = setattr", "change(api, 'run', replacement)"),
        ("first = change = delattr\nlast = first", "last(api, 'run')"),
        (
            "import builtins as tools\nchange = tools.setattr",
            "change(api, 'run', replacement)",
        ),
        ("import builtins as tools\nother = tools", "other.delattr(api, 'run')"),
        (
            "from builtins import delattr as remove\nchange = remove",
            "change(api, 'run')",
        ),
        ("(change,) = (setattr,)", "change(api, 'run', replacement)"),
        ("bundle = [delattr]\n[change] = bundle", "change(api, 'run')"),
        (
            "first = setattr\nchange = first\nfirst = change",
            "change(api, 'run', replacement)",
        ),
        ("", "(change := setattr)(api, 'run', replacement)"),
        pytest.param("", "vars(api)['run'] = replacement", id="vars-store"),
        pytest.param(
            "import builtins as tools\nother = tools",
            "other.vars(api)['run'] = replacement",
            id="vars-module-alias",
        ),
        pytest.param(
            "from builtins import vars as namespace\nchange = namespace",
            "del change(api)['run']",
            id="vars-function-alias",
        ),
    ],
)
def test_assigned_mutation_helpers_withhold_only_the_affected_call(bindings, mutation):
    source = f"import client as api\n{bindings}\n{mutation}\napi.run()\napi.status()\n"
    assert _references(source, {"client.run", "client.status"}) == {
        ("call", "client.status"): {len(source.splitlines())},
    }


@pytest.mark.parametrize(
    ("bindings", "call"),
    [
        ("from custom import setattr", "setattr(api, 'other', replacement)"),
        ("setattr = custom", "setattr(api, 'other', replacement)"),
        ("change = setattr\nchange = custom", "change(api, 'other', replacement)"),
        (
            "import builtins as tools\ntools = custom",
            "tools.setattr(api, 'other', replacement)",
        ),
        (
            "import builtins as tools\ntools.setattr = custom",
            "tools.setattr(api, 'other', replacement)",
        ),
        ("from custom import vars", "vars(api)['other'] = replacement"),
    ],
)
def test_rebound_mutation_helpers_are_receiver_escapes(bindings, call):
    source = (
        f"import client as api\nimport peer\n{bindings}\n{call}\n"
        "api.run()\npeer.run()\n"
    )
    assert _references(source, {"client", "client.run", "peer.run"}) == {
        ("import", "client"): {1},
        ("call", "peer.run"): {len(source.splitlines())},
    }


@pytest.mark.parametrize(
    "mutation",
    [
        "api.__dict__.update(run=replacement)",
        "alias = [api][0]\nalias.run = replacement",
        "vars(api)['run'] = replacement",
        "if enabled:\n    import client as other\n    other.run = replacement",
        "for alias in (api,):\n    alias.run = replacement",
        "match api:\n    case alias:\n        alias.run = replacement",
        "def replace(module):\n    module.run = replacement\nreplace(api)",
        "def replace(module=api):\n    module.run = replacement\nreplace()",
    ],
    ids=[
        "namespace-mutation",
        "opaque-alias-mutation",
        "vars-mutation",
        "conditional-import",
        "iteration",
        "match-capture",
        "local-helper",
        "mutated-default",
    ],
)
def test_impact_withholds_mutation_citation_and_keeps_native_coverage(
    tmp_path,
    mutation,
):
    repo = init(tmp_path / "peer")
    mutated, control = "bridge/rebound.py", "bridge/unmodified.py"
    required = "client.py"
    target = "client.run"
    pin = commit(
        repo,
        {
            required: "def run(): pass\n",
            mutated: f"import client as api\n{mutation}\napi.run()\n",
            control: "import client as api\noriginal = api.__dict__['run']\napi.run()\n",
        },
    )
    mutated_line = len(mutation.splitlines()) + 2
    facts = [
        fact(repo, path, "call", "run", target=target, start=line, end=line)
        for path, line in ((mutated, mutated_line), (control, 3))
    ]
    request = {"baseline": {}, "snapshot": [{**pin, "repo_id": "peer"}]}
    snapshot, grant = projection(
        [pin],
        facts,
        {"peer": sorted((mutated, control, required))},
        policy_digest=digest(request["baseline"]),
    )
    native_keys = {("peer", required)}
    native = impact.NativeImpact(
        native_keys, native_keys, {target: native_keys}, native_keys, set()
    )

    result = impact.audit_impact(
        request, native, encode(snapshot), grant, {"peer": repo}
    )

    assert result["status"] == "verified"
    assert result["coverage"] == "native_inventory"
    assert (
        result["changed"] == result["required"] == [{"repo": "peer", "path": required}]
    )
    assert result["native_required_count"] == 1
    assert result["supplemental"] == [{"repo": "peer", "path": control}]
    assert result["uncorroborated_leads"] == 1


def test_impact_relative_mutation_is_specific_to_the_cited_package(tmp_path):
    repo = init(tmp_path / "peer")
    module = "pkg/client.py"
    mutated, control, sibling = "pkg/caller.py", "other/caller.py", "pkg/sibling.py"
    prefix = (
        "import pkg.client as api\n"
        "from . import client as other\n"
        "other.run = replacement\n"
    )
    caller = prefix + "api.run()\nother.run()\n"
    pin = commit(
        repo,
        {
            "pkg/__init__.py": "",
            "other/__init__.py": "",
            "other/client.py": "def run(): pass\n",
            module: "def run(): pass\ndef status(): pass\n",
            mutated: caller,
            control: caller,
            sibling: prefix + "api.status()\n",
        },
    )
    facts = [
        fact(repo, mutated, "call", "run", target="pkg.client.run", start=4, end=4),
        fact(repo, mutated, "call", "run", target="pkg.client.run", start=5, end=5),
        fact(repo, control, "call", "run", target="pkg.client.run", start=4, end=4),
        fact(
            repo, sibling, "call", "status", target="pkg.client.status", start=4, end=4
        ),
    ]
    request = {"baseline": {}, "snapshot": [{**pin, "repo_id": "peer"}]}
    snapshot, grant = projection(
        [pin],
        facts,
        {"peer": sorted((module, mutated, control, sibling))},
        policy_digest=digest(request["baseline"]),
    )
    required = {("peer", module)}
    targets = {"pkg.client.run": required, "pkg.client.status": required}
    native = impact.NativeImpact(required, required, targets, required, set())

    result = impact.audit_impact(
        request, native, encode(snapshot), grant, {"peer": repo}
    )

    assert result["coverage"] == "native_inventory"
    assert result["required"] == [{"repo": "peer", "path": module}]
    assert result["supplemental"] == [
        {"repo": "peer", "path": control},
        {"repo": "peer", "path": sibling},
    ]
    assert result["uncorroborated_leads"] == 2


def test_impact_withholds_call_through_aliased_namespace_member(tmp_path):
    app, peer = [init(tmp_path / repo) for repo in ("app", "peer")]
    module = "client/routes.py"
    interface = "def run(): return {}\ndef status(): return 0\n"
    base = commit(app, {"client/__init__.py": "", module: interface.format(1)})
    head = commit(app, {module: interface.format(2)})
    mutated, control = "bridge/rebound.py", "bridge/unmodified.py"
    store, delete, sibling = "bridge/store.py", "bridge/delete.py", "bridge/sibling.py"
    imported = "import client.routes\n"
    prefix = imported + "alias = client.__dict__['routes']\n"
    write = imported + "client.__dict__['routes'].run = replacement\n"
    peer_sources = {
        mutated: prefix + "alias.run = replacement\nclient.routes.run()\n",
        control: prefix + "client.routes.run()\n",
        store: write + "client.routes.run()\n",
        delete: imported + "del client.__dict__['routes'].run\nclient.routes.run()\n",
        sibling: write + "client.routes.status()\n",
    }
    peer_head = commit(peer, peer_sources)
    request = {
        "baseline": {},
        "repo_id": "app",
        "snapshot": [{**pin, "repo_id": pin["id"]} for pin in (head, peer_head)],
    }
    roots = {"app": app, "peer": peer}
    native = impact.native_impact(
        request, roots, impact.inventory(request, roots), base["commit"], base["tree"]
    )
    target = "client.routes.run"
    assert native.targets[target] == {("app", module)}
    facts = [
        fact(peer, path, "call", "run", target=target, start=line, end=line)
        for path, line in ((mutated, 4), (control, 3), (store, 3), (delete, 3))
    ]
    facts.append(
        fact(
            peer,
            sibling,
            "call",
            "status",
            target="client.routes.status",
            start=3,
            end=3,
        )
    )
    snapshot, grant = projection(
        [head, peer_head],
        facts,
        {"app": [module], "peer": sorted(peer_sources)},
        policy_digest=digest(request["baseline"]),
    )

    result = impact.audit_impact(request, native, encode(snapshot), grant, roots)

    assert result["status"] == "verified"
    assert result["coverage"] == "native_inventory"
    assert result["changed"] == result["required"] == [{"repo": "app", "path": module}]
    assert result["supplemental"] == [
        {"repo": "peer", "path": sibling},
        {"repo": "peer", "path": control},
    ]
    assert result["uncorroborated_leads"] == 3


def test_local_impact_withholds_unchanged_competing_package(tmp_path):
    repo = init(tmp_path / "app")
    module, package, control = "client.py", "client/__init__.py", "other.py"
    caller, independent = "bridge/caller.py", "bridge/independent.py"
    original = "def run(): return 1\n"
    base = commit(
        repo,
        {
            "pyproject.toml": "[project]\nname = 'fixture'\n",
            module: original,
            package: original,
            control: original,
            caller: "import client\nclient.run()\n",
            independent: "import other\nother.run()\n",
        },
    )
    pin = commit(
        repo, {module: "def run(): return 2\n", control: "def run(): return 3\n"}
    )
    request = {
        "baseline": {},
        "repo_id": "app",
        "snapshot": [{**pin, "repo_id": "app"}],
    }
    roots = {"app": repo}
    native = impact.native_impact(
        request, roots, impact.inventory(request, roots), base["commit"], base["tree"]
    )
    assert native.diff == {("app", module), ("app", control)}
    assert native.targets["client.run"] == {("app", module)}
    facts = [
        fact(repo, path, "call", "run", target=target, start=2, end=2)
        for path, target in ((caller, "client.run"), (independent, "other.run"))
    ]
    snapshot, grant = projection(
        [pin],
        facts,
        {"app": sorted((module, control, caller, independent))},
        policy_digest=digest(request["baseline"]),
    )

    result = impact.audit_impact(request, native, encode(snapshot), grant, roots)

    assert result["status"] == "verified"
    assert result["uncorroborated_leads"] == 1
    assert {"repo": "app", "path": caller} not in result["supplemental"]
    assert {"repo": "app", "path": independent} in result["affected"]


def test_package_export_shadows_changed_submodule_for_member_import(tmp_path):
    app, peer = [init(tmp_path / repo) for repo in ("app", "peer")]
    module, package = "pkg/run.py", "pkg/__init__.py"
    base = commit(
        app,
        {
            package: "def run(): return 'package export'\n",
            module: "def execute(): return 1\n",
        },
    )
    head = commit(app, {module: "def execute(): return 2\n"})
    ambiguous, direct = "bridge/ambiguous.py", "bridge/direct.py"
    peer_head = commit(
        peer,
        {
            ambiguous: "from pkg import run\nrun()\n",
            direct: "import pkg.run as runner\nrunner.execute()\n",
        },
    )
    request = {
        "baseline": {},
        "repo_id": "app",
        "snapshot": [{**pin, "repo_id": pin["id"]} for pin in (head, peer_head)],
    }
    roots = {"app": app, "peer": peer}
    native = impact.native_impact(
        request, roots, impact.inventory(request, roots), base["commit"], base["tree"]
    )
    assert native.diff == native.required == {("app", module)}
    assert native.targets["pkg.run"] == {("app", module)}
    facts = [
        fact(peer, ambiguous, "import", "run", target="pkg.run", start=1, end=1),
        fact(peer, ambiguous, "call", "run", target="pkg.run", start=2, end=2),
        fact(peer, direct, "call", "execute", target="pkg.run.execute", start=2, end=2),
    ]
    snapshot, grant = projection(
        [head, peer_head],
        facts,
        {"app": [module], "peer": [ambiguous, direct]},
        policy_digest=digest(request["baseline"]),
    )

    result = impact.audit_impact(request, native, encode(snapshot), grant, roots)

    assert result["status"] == "verified"
    assert result["coverage"] == "native_inventory"
    assert result["changed"] == result["required"] == [{"repo": "app", "path": module}]
    assert result["supplemental"] == [{"repo": "peer", "path": direct}]
    assert result["uncorroborated_leads"] == 2


def test_parent_package_import_does_not_corroborate_changed_submodule(tmp_path):
    app, peer = [init(tmp_path / repo) for repo in ("app", "peer")]
    module, package = "pkg/sub.py", "pkg/__init__.py"
    base = commit(
        app,
        {
            package: "class Local:\n    def run(self): return 'package export'\nsub = Local()\n",
            module: "def run(): return 1\n",
        },
    )
    head = commit(app, {module: "def run(): return 2\n"})
    parent, direct, member = (
        "bridge/parent.py",
        "bridge/direct.py",
        "bridge/member.py",
    )
    peer_head = commit(
        peer,
        {
            parent: "import pkg\npkg.sub.run()\n",
            direct: "import pkg\nimport pkg.sub\npkg.sub.run()\n",
            member: "from pkg.sub import run\nrun()\n",
        },
    )
    request = {
        "baseline": {},
        "repo_id": "app",
        "snapshot": [{**pin, "repo_id": pin["id"]} for pin in (head, peer_head)],
    }
    roots = {"app": app, "peer": peer}
    native = impact.native_impact(
        request, roots, impact.inventory(request, roots), base["commit"], base["tree"]
    )
    assert native.diff == native.required == {("app", module)}
    target = "pkg.sub.run"
    assert native.targets[target] == {("app", module)}
    facts = [
        fact(peer, path, "call", "run", target=target, start=line, end=line)
        for path, line in ((parent, 2), (direct, 3), (member, 2))
    ]
    snapshot, grant = projection(
        [head, peer_head],
        facts,
        {"app": [module], "peer": sorted((parent, direct, member))},
        policy_digest=digest(request["baseline"]),
    )

    result = impact.audit_impact(request, native, encode(snapshot), grant, roots)

    assert result["status"] == "verified"
    assert result["coverage"] == "native_inventory"
    assert result["changed"] == result["required"] == [{"repo": "app", "path": module}]
    assert result["supplemental"] == [
        {"repo": "peer", "path": direct},
        {"repo": "peer", "path": member},
    ]
    assert result["uncorroborated_leads"] == 1


def test_explicit_submodule_import_does_not_corroborate_package_interface(tmp_path):
    app, peer = [init(tmp_path / repo) for repo in ("app", "peer")]
    package, module = "pkg/__init__.py", "pkg/run.py"
    base = commit(
        app, {package: "def run(): return 1\n", module: "def execute(): return 3\n"}
    )
    head = commit(app, {package: "def run(): return 2\n"})
    direct = "bridge/direct.py"
    aliased = "bridge/aliased.py"
    source_module = "bridge/source_module.py"
    member = "bridge/member.py"
    retained = "bridge/retained.py"
    nested = "bridge/nested.py"
    nested_retained = "bridge/nested_retained.py"
    nested_member = "bridge/nested_member.py"
    deferred = "bridge/deferred.py"
    invoked = "bridge/invoked.py"
    invoked_after = "bridge/invoked_after.py"
    lookup_after = "bridge/lookup_after.py"
    captured_after = "bridge/captured_after.py"
    definition_default = "bridge/definition_default.py"
    default_load = "bridge/default_load.py"
    transitive = "bridge/transitive.py"
    transitive_after = "bridge/transitive_after.py"
    helpers = "import pkg\ndef load():\n    import pkg.run as runner\ndef start():\n    load()\n"
    peer_head = commit(
        peer,
        {
            direct: "import pkg.run\npkg.run()\n",
            aliased: "import pkg\nimport pkg.run as runner\npkg.run()\n",
            source_module: "import pkg\nfrom pkg.run import execute\npkg.run()\n",
            member: "from pkg import run\nrun()\n",
            retained: "from pkg import run\nimport pkg.run as runner\nrun()\n",
            nested: "import pkg\nif flag:\n    import pkg.run as runner\npkg.run()\n",
            nested_retained: "from pkg import run\nif flag:\n    import pkg.run as runner\nrun()\n",
            nested_member: "if flag:\n    from pkg.run import execute\nfrom pkg import run\nrun()\n",
            deferred: "import pkg\ndef later():\n    import pkg.run as runner\npkg.run()\n",
            invoked: "import pkg\ndef load():\n    import pkg.run as runner\nload()\npkg.run()\n",
            invoked_after: "import pkg\ndef load():\n    import pkg.run as runner\npkg.run()\nload()\n",
            lookup_after: "import pkg\ndef invoke():\n    pkg.run()\nimport pkg.run as runner\ninvoke()\n",
            captured_after: "from pkg import run\ndef invoke():\n    run()\nimport pkg.run as runner\ninvoke()\n",
            definition_default: "import pkg\ndef invoke(value=pkg.run()): pass\nimport pkg.run as runner\n",
            default_load: "import pkg\ndef load():\n    import pkg.run as runner\ndef configure(value=load()): pass\npkg.run()\n",
            transitive: helpers + "start()\npkg.run()\n",
            transitive_after: helpers + "pkg.run()\nstart()\n",
        },
    )
    request = {
        "baseline": {},
        "repo_id": "app",
        "snapshot": [{**pin, "repo_id": pin["id"]} for pin in (head, peer_head)],
    }
    roots = {"app": app, "peer": peer}
    native = impact.native_impact(
        request, roots, impact.inventory(request, roots), base["commit"], base["tree"]
    )
    assert native.diff == native.required == {("app", package)}
    assert native.targets["pkg.run"] == {("app", package)}
    facts = [
        fact(peer, path, kind, "run", target="pkg.run", start=line, end=line)
        for path, kind, line in (
            (direct, "import", 1),
            (direct, "call", 2),
            (aliased, "call", 3),
            (source_module, "import", 2),
            (source_module, "call", 3),
            (member, "import", 1),
            (member, "call", 2),
            (retained, "call", 3),
            (nested, "call", 4),
            (nested_retained, "call", 4),
            (nested_member, "import", 3),
            (nested_member, "call", 4),
            (deferred, "call", 4),
            (invoked, "call", 5),
            (invoked_after, "call", 4),
            (lookup_after, "call", 3),
            (captured_after, "call", 3),
            (definition_default, "call", 2),
            (default_load, "call", 5),
            (transitive, "call", 7),
            (transitive_after, "call", 6),
        )
    ]
    snapshot, grant = projection(
        [head, peer_head],
        facts,
        {
            "app": [package],
            "peer": sorted(
                (
                    direct,
                    aliased,
                    member,
                    retained,
                    source_module,
                    nested,
                    nested_retained,
                    nested_member,
                    deferred,
                    invoked,
                    invoked_after,
                    lookup_after,
                    captured_after,
                    definition_default,
                    default_load,
                    transitive,
                    transitive_after,
                )
            ),
        },
        policy_digest=digest(request["baseline"]),
    )

    result = impact.audit_impact(request, native, encode(snapshot), grant, roots)

    assert result["status"] == "verified"
    assert result["coverage"] == "native_inventory"
    assert result["changed"] == result["required"] == [{"repo": "app", "path": package}]
    assert result["supplemental"] == [
        {"repo": "peer", "path": captured_after},
        {"repo": "peer", "path": deferred},
        {"repo": "peer", "path": definition_default},
        {"repo": "peer", "path": invoked_after},
        {"repo": "peer", "path": member},
        {"repo": "peer", "path": nested_retained},
        {"repo": "peer", "path": retained},
        {"repo": "peer", "path": transitive_after},
    ]
    assert result["uncorroborated_leads"] == 12


@pytest.mark.parametrize(
    ("source_package", "import_line", "corroborated"),
    (
        (("pkg",), "from .run import execute", set()),
        (("pkg", "nested"), "from ..run import execute", set()),
        (("pkg",), "from pkg.run import execute", set()),
        (("other",), "from .run import execute", {3}),
    ),
)
def test_package_interface_observes_relative_submodule_loads(
    source_package, import_line, corroborated
):
    refs = _references(
        f"import pkg\n{import_line}\npkg.run()\n",
        {"pkg.run"},
        target_modules={"pkg.run": "pkg"},
        source_package=source_package,
    )
    assert refs.get(("call", "pkg.run"), set()) == corroborated


@pytest.mark.parametrize(
    ("inner_import", "assignment"),
    [
        ("import pkg.run as runner", "loader = load"),
        ("from pkg.run import execute", "alias = load\nloader = alias"),
        ("from .run import execute", "loader: object = load"),
    ],
)
def test_package_interface_observes_aliased_helper_loads(inner_import, assignment):
    source = (
        f"import pkg\nimport peer\ndef load():\n    {inner_import}\n"
        f"{assignment}\npkg.run()\nloader()\npkg.run()\npeer.run()\n"
    )
    line = len(source.splitlines())
    assert _references(
        source,
        {"pkg.run", "peer.run"},
        target_modules={"pkg.run": "pkg"},
        source_package=("pkg",),
    ) == {("call", "pkg.run"): {line - 3}, ("call", "peer.run"): {line}}


def test_package_interface_uses_whole_components_for_dotted_prefixes():
    suffix = ".node" * 512
    source = (
        f"import pkg\nimport peer\nimport pkg.runner{suffix} as sibling\n"
        f"pkg.run()\nimport pkg.run{suffix} as child\npkg.run()\npeer.run()\n"
    )
    assert len(source.encode()) < impact.MAX_LEAD_BLOB_BYTES
    assert _references(
        source, {"pkg.run", "peer.run"}, target_modules={"pkg.run": "pkg"}
    ) == {("call", "pkg.run"): {4}, ("call", "peer.run"): {7}}


@pytest.mark.parametrize(
    ("definitions", "corroborated"),
    [
        ("def configure(value=load()): pass", False),
        ("async def configure(*, value=load()): pass", False),
        ("configure = lambda value=load(): value", False),
        ("@load()\ndef configure(): pass", False),
        ("@load\ndef configure(): pass", False),
        ("def configure():\n    load()", True),
        ("configure = lambda: load()", True),
        ("def configure(value: load()) -> load(): pass", sys.version_info >= (3, 14)),
    ],
)
def test_package_interface_observes_definition_time_submodule_loads(
    definitions, corroborated
):
    source = (
        "import pkg\nimport peer\ndef load(function=None):\n"
        "    from pkg.run import execute\n    return lambda fn: fn\n"
        f"{definitions}\npkg.run()\npeer.run()\n"
    )
    lines = len(source.splitlines())
    expected = {("call", "peer.run"): {lines}}
    if corroborated:
        expected["call", "pkg.run"] = {lines - 1}
    assert (
        _references(source, {"pkg.run", "peer.run"}, target_modules={"pkg.run": "pkg"})
        == expected
    )


def test_bare_decorator_load_follows_default_evaluation():
    source = (
        "import pkg\ndef decorate(function):\n"
        "    from pkg.run import execute\n    return function\n"
        "@decorate\ndef configure(value=pkg.run()): pass\npkg.run()\n"
    )
    assert _references(source, {"pkg.run"}, target_modules={"pkg.run": "pkg"}) == {
        ("call", "pkg.run"): {6},
    }


def test_bare_class_decorator_load_follows_class_body():
    source = (
        "import pkg\ndef decorate(cls):\n"
        "    from pkg.run import execute\n    return cls\n"
        "@decorate\nclass Box:\n    before = pkg.run()\npkg.run()\n"
    )
    assert _references(source, {"pkg.run"}, target_modules={"pkg.run": "pkg"}) == {
        ("call", "pkg.run"): {7},
    }


@pytest.mark.parametrize(
    "case",
    ["wildcard", "aliases", "helpers", "escapes", "returns", "mutated"],
)
def test_incomplete_mutation_analysis_leaves_member_imports_uncorroborated(
    monkeypatch, case
):
    extra = "from helpers import *\n" if case == "wildcard" else ""
    source = (
        f"import client as api\n{extra}"
        "api.run = replacement\n"
        "from client import run\n"
        "from client import status\n"
    )
    if case == "aliases":
        monkeypatch.setattr(impact, "_assignment_aliases", lambda *_: None)
    elif case == "helpers":
        monkeypatch.setattr(impact, "_mutation_helpers", lambda *_: None)
    elif case == "escapes":
        monkeypatch.setattr(impact, "_record_escapes", lambda *_: False)
    elif case == "returns":
        monkeypatch.setattr(impact, "_record_return_aliases", lambda *_: None)
    elif case == "mutated":
        monkeypatch.setattr(impact, "_mutated_import_paths", lambda *_: None)
    if case in {"helpers", "escapes"}:
        source += "touch(api)\n"
    member_start = 4 if case == "wildcard" else 3
    assert _references(source, {"client", "client.run", "client.status"}) == {
        ("import", "client"): {1, member_start, member_start + 1}
    }


@pytest.mark.parametrize(
    ("expr", "keeps_status"),
    [
        ("api if enabled else peer", True),
        ("api or peer", True),
        ("[api, peer][0]", False),
    ],
)
def test_unresolved_return_expression_tracks_possible_imported_receivers(
    expr, keeps_status
):
    source = (
        "import client as api\nimport peer\nimport other\n"
        f"def get_api(): return {expr}\n"
        "get_api().run = replacement\n"
        "api.run()\napi.status()\npeer.run()\npeer.status()\nother.run()\n"
    )
    expected = {("call", "other.run"): {10}}
    if keeps_status:
        expected[("call", "client.status")] = {7}
        expected[("call", "peer.status")] = {9}
    assert (
        _references(
            source,
            {"client.run", "client.status", "peer.run", "peer.status", "other.run"},
        )
        == expected
    )


def test_future_annotations_do_not_load_submodule_at_definition():
    source = (
        "from __future__ import annotations\nimport pkg\ndef load():\n"
        "    from pkg.run import execute\n"
        "def configure(value: load()) -> load(): pass\npkg.run()\n"
    )
    assert _references(source, {"pkg.run"}, target_modules={"pkg.run": "pkg"}) == {
        ("call", "pkg.run"): {6},
    }


def test_impact_checks_python_source_eligibility_per_cited_path(tmp_path, monkeypatch):
    repo = init(tmp_path / "peer")
    caller = "from client import run\nrun()\n"
    python, stub, fixture, prose = (
        "bridge/caller.py",
        "bridge/caller.pyi",
        "fixtures/caller.txt",
        "docs/example.md",
    )
    sources = {python: caller, stub: caller, fixture: caller, prose: caller + "\n"}
    pin = commit(repo, {**sources, "client.py": "def run(): pass\n"})
    facts = [
        fact(repo, path, "call", "run", target="client.run", start=2, end=2)
        for path in sources
    ]
    assert facts[0]["blob"] == facts[1]["blob"] == facts[2]["blob"] != facts[3]["blob"]
    request = {"baseline": {}, "snapshot": [{**pin, "repo_id": "peer"}]}
    snapshot, grant = projection(
        [pin],
        facts,
        {"peer": sorted(sources)},
        policy_digest=digest(request["baseline"]),
    )
    native = impact.NativeImpact(
        set(), set(), {"client.run": {("peer", "client.py")}}, set(), set()
    )
    read_blobs = impact.read_blobs
    requested = []

    def observe_blobs(root, oids, **kwargs):
        requested.extend(oids)
        return read_blobs(root, oids, **kwargs)

    monkeypatch.setattr(impact, "read_blobs", observe_blobs)
    result = impact.audit_impact(
        request, native, encode(snapshot), grant, {"peer": repo}
    )
    assert result["status"] == "verified"
    assert result["supplemental"] == [
        {"repo": "peer", "path": python},
        {"repo": "peer", "path": stub},
    ]
    assert result["uncorroborated_leads"] == 2
    assert requested == [facts[0]["blob"]]


def test_removed_package_interface_is_not_corroborated_against_base(tmp_path):
    app, peer = [init(tmp_path / repo) for repo in ("app", "peer")]
    package, module = "pkg/__init__.py", "pkg/run.py"
    base = commit(
        app, {package: "def run(): return 1\n", module: "def execute(): return 3\n"}
    )
    head = commit(app, {package: "# run removed\n"})
    caller = "bridge/member.py"
    peer_head = commit(peer, {caller: "from pkg import run\nrun()\n"})
    request = {
        "baseline": {},
        "repo_id": "app",
        "snapshot": [{**pin, "repo_id": pin["id"]} for pin in (head, peer_head)],
    }
    roots = {"app": app, "peer": peer}
    native = impact.native_impact(
        request, roots, impact.inventory(request, roots), base["commit"], base["tree"]
    )
    assert native.diff == native.required == {("app", package)}
    assert native.targets["pkg.run"] == {("app", package)}
    assert native.head_targets is not None
    assert "pkg.run" not in native.head_targets
    facts = [
        fact(peer, caller, kind, "run", target="pkg.run", start=line, end=line)
        for kind, line in (("import", 1), ("call", 2))
    ]
    snapshot, grant = projection(
        [head, peer_head],
        facts,
        {"app": [package], "peer": [caller]},
        policy_digest=digest(request["baseline"]),
    )
    result = impact.audit_impact(request, native, encode(snapshot), grant, roots)
    assert result["status"] == "verified"
    assert result["supplemental"] == []
    assert result["uncorroborated_leads"] == 2


def test_package_interface_observes_async_helper_loads():
    source = (
        "import asyncio\nimport pkg\nimport peer\n"
        "async def load():\n"
        "    from pkg.run import execute\n"
        "asyncio.run(load())\n"
        "pkg.run()\n"
        "peer.run()\n"
    )
    assert _references(
        source, {"pkg.run", "peer.run"}, target_modules={"pkg.run": "pkg"}
    ) == {("call", "peer.run"): {8}}
