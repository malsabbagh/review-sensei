"""Operator controls and synthetic GitHub history. No network or real profiles."""

import json
import sys
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from autofix_github import APP, CONFIG, History
from review_sensei_github import autofix_enrollment as enrollment
from test_autofix_contract import arguments, fixture
from test_autofix_installed import install_code, package
from test_autofix_preview import NOW, CodeLedger

from review_sensei.autofix import private
from review_sensei.autofix.admission import CodeIdentity
from review_sensei.autofix.contract import canonical, digest
from review_sensei.autofix.installed import Installation, sha
from review_sensei.autofix.routing import CodeGrant
from review_sensei.errors import ReviewInputError

pytestmark = pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"), reason="POSIX operator store"
)


class Controls:
    """A small installed tree, trusted policy and authentic v6 synthetic records."""

    def __init__(self, base, monkeypatch):
        self.root = base / "operator"
        self.root.mkdir(mode=0o700)
        (self.root / "records").mkdir(mode=0o700)
        self.code = install_code(base)
        oracle = canonical({"field": "attempts", "equals": 2})
        self.history = History(oracle=sha(oracle))
        routes = canonical(self.history.routes)
        for name, raw in (
            ("policy.yml", CONFIG),
            ("oracle.json", oracle),
            ("seal.key", bytes(range(32))),
            ("github-fixture.json", routes),
        ):
            private.create(self.root / name, raw)
        self.caps = fixture("capabilities")
        self.caps["platform"] = sys.platform
        facts = arguments()
        config = facts["request"]["configuration_sha256"]
        self.caps["profiles"][0]["configuration_sha256"] = config
        for name in ("baseline", "verification"):
            facts[name]["oracle_sha256"] = sha(oracle)
        identity = CodeIdentity("codex", "synthetic-model", config)
        self.ledger = CodeLedger(
            self.history.admit(), SimpleNamespace(identity=identity), facts
        )
        grant = CodeGrant(
            configuration_sha256=config,
            platform=sys.platform,
            execution="local",
            authentication="synthetic",
            inference="local",
            context="native-only",
            egress_allowed=False,
            qualified=True,
            expires_at=NOW + 1000,
            attempt_seconds=120,
            max_proposal_bytes=65536,
        )
        self.doc = {
            "schema": "sensei.autofix-enrollment/1",
            "scope": asdict(self.history.scope) | {"reads": []},
            "app": asdict(APP),
            "code": {
                k: str(v) if isinstance(v, Path) else v
                for k, v in asdict(self.code).items()
            },
            "grant": asdict(grant),
            "qualification": "synthetic",
            "fixture_sha256": sha(routes),
        }
        for prefix, name in (
            ("github", "review_sensei_github"),
            ("review", "review_sensei"),
        ):
            wheel = base / (name + ".whl")
            module, build = package(base / "review-site", name, wheel)
            self.doc[prefix + "_wheel"] = str(wheel)
            self.doc[prefix + "_build_sha256"] = build
            if prefix == "review":
                monkeypatch.setattr(
                    enrollment, "review_sensei", SimpleNamespace(__file__=str(module))
                )
            else:
                monkeypatch.setattr(enrollment, "__file__", str(module))
        self.save()
        self.commands: list[str] = []

        def command(code, args, *, key):
            assert code == self.code and args[0] == "autofix"
            self.commands.append(args[1])
            if args[1] == "capabilities":
                assert key is None
                return self.caps

            def option(flag):
                return Path(args[args.index(flag) + 1]) if flag in args else None

            return self.ledger.invoke(
                args[1],
                root=self.root,
                request_path=option("--request"),
                key=key,
                output=option("--patch-output"),
                read_only="--read-only" in args,
            )

        monkeypatch.setattr(Installation, "command", command)
        monkeypatch.setattr(enrollment, "time", SimpleNamespace(time=lambda: NOW))
        monkeypatch.setattr(enrollment, "os", SimpleNamespace(environ={}))
        monkeypatch.setattr(
            enrollment.GitHubReader,
            "authenticated",
            lambda *_: pytest.fail("unexpected live reader"),
        )

    def write(self, name, raw):
        path = self.root / name
        path.unlink(missing_ok=True)
        private.create(path, raw)

    def save(self):
        self.write("enrollment.json", canonical(self.doc))

    def load(self):
        return enrollment.load_enrollment(self.root, now=NOW)

    @property
    def subject(self):
        return dict(
            pr="example/rules#42", head=self.history.head, label=self.history.label
        )


@pytest.fixture
def controls(tmp_path, monkeypatch):
    return Controls(tmp_path.resolve(), monkeypatch)


def test_synthetic_admission_is_bound_again_to_the_private_controls(controls):
    en = controls.load()
    assert en.control_sha256 == digest(controls.doc) and en.synthetic
    assert repr(en.key) not in repr(en)
    session = en.session(**controls.subject)
    assert session.current() == session.subject == controls.history.admit()
    assert session.selection.identity.model == "synthetic-model"
    assert controls.commands == ["capabilities"]
    controls.doc["grant"]["attempt_seconds"] += 1
    controls.save()
    with pytest.raises(ReviewInputError, match="control_changed"):
        session.current()
    assert controls.commands == ["capabilities"]


@pytest.mark.parametrize(
    "change,reason",
    [
        ("extra", "invalid_enrollment"),
        ("version", "invalid_enrollment"),
        ("reads", "invalid_enrollment"),
        ("array", "invalid_enrollment"),
        ("relative", "invalid_enrollment_path"),
        ("traversal", "invalid_enrollment_path"),
        ("app", "invalid_app_identity"),
        ("mode", "disabled"),
        ("disabled", "disabled"),
        ("fixture-type", "qualification_changed"),
        ("fixture-missing", "qualification_changed"),
        ("auth", "qualification_changed"),
        ("home", "qualification_changed"),
        ("qualification", "qualification_changed"),
        ("fixture-hash", "fixture_changed"),
        ("review-build", "wheel_changed"),
        ("github-build", "wheel_changed"),
        ("code-build", "wheel_changed"),
        ("untrusted", "untrusted_wheel"),
    ],
)
def test_invalid_operator_declaration_never_calls_code(controls, change, reason):
    doc = controls.doc
    if change == "extra":
        doc["endpoint"] = "not-allowed"
    elif change == "version":
        doc["schema"] = "future/9"
    elif change == "reads":
        doc["scope"]["reads"] = "all"
    elif change == "array":
        doc["code"] = [list(pair) for pair in doc["code"].items()]
    elif change in ("relative", "traversal"):
        doc["code"]["state"] = "relative" if change == "relative" else "/other/../state"
    elif change == "app":
        doc["app"]["bot_id"] = True
    elif change == "mode":
        doc["scope"]["mode"] = "apply"
    elif change == "disabled":
        doc["scope"]["enabled"] = False
    elif change == "auth":
        doc["grant"]["authentication"] = "existing-native-account"
    elif change == "home":
        doc["code"]["home"] = str(controls.root)
    elif change == "qualification":
        doc["qualification"] = "operator"
    elif change.startswith("fixture-"):
        doc["fixture_sha256"] = {
            "fixture-type": True,
            "fixture-missing": None,
            "fixture-hash": "a" * 64,
        }[change]
    elif change == "untrusted":
        doc["review_wheel"] = str(controls.code.repository / "wheel")
    else:
        target, field = {
            "code-build": (doc["code"], "build_sha256"),
            "review-build": (doc, "review_build_sha256"),
            "github-build": (doc, "github_build_sha256"),
        }[change]
        target[field] = digest("other wheel")
    controls.save()
    with pytest.raises(ReviewInputError, match=reason):
        controls.load()
    assert not controls.commands


@pytest.mark.parametrize(
    "section,field",
    [("scope", "mode"), ("app", "login"), ("code", "home"), ("grant", "expires_at")],
)
@pytest.mark.parametrize("change", ["missing", "extra", "array"])
def test_enrollment_sections_are_closed_before_construction(
    controls, section, field, change
):
    value = controls.doc[section]
    if change == "missing":
        del value[field]
    elif change == "extra":
        value["unexpected"] = "unsupported"
    else:
        controls.doc[section] = [list(pair) for pair in value.items()]
    controls.save()
    with pytest.raises(ReviewInputError, match="^autofix_invalid_enrollment$"):
        controls.load()
    assert not controls.commands


@pytest.mark.parametrize(
    "section,field,value",
    [("code", "version", 1), ("code", "home", False), ("scope", "reads", [[]])],
)
def test_invalid_nested_field_types_are_held_before_lookup(
    controls, section, field, value
):
    controls.doc[section][field] = value
    controls.save()
    with pytest.raises(ReviewInputError, match="^autofix_invalid_enrollment$"):
        controls.load()
    assert not controls.commands


@pytest.mark.parametrize("name", ["state", "repository", "executable", "wheel", "home"])
@pytest.mark.parametrize("value", [1, []])
@pytest.mark.parametrize("first", [False, True])
def test_installation_types_checked_before_any_path_conversion(
    controls, monkeypatch, name, value, first
):
    def unexpected(*args):
        pytest.fail("path conversion before field validation")

    monkeypatch.setattr(enrollment, "_path", unexpected)
    code = controls.doc["code"]
    del code[name]
    field = {name: value}
    controls.doc["code"] = field | code if first else code | field
    controls.write("enrollment.json", json.dumps(controls.doc).encode())
    with pytest.raises(ReviewInputError, match="^autofix_invalid_enrollment$"):
        controls.load()
    assert not controls.commands


@pytest.mark.parametrize(
    "name,reason",
    [
        ("policy.yml", "policy_changed"),
        ("oracle.json", "oracle_changed"),
        ("seal.key", "seal_key_invalid"),
        ("github-fixture.json", "fixture_changed"),
    ],
)
def test_changed_control_bytes_are_never_accepted(controls, name, reason):
    existing = controls.load()
    controls.write(name, b"changed")
    with pytest.raises(ReviewInputError, match=reason):
        controls.load()
    if name == "github-fixture.json":
        with pytest.raises(ReviewInputError, match="fixture_changed"):
            existing.reader()
    assert not controls.commands


def test_live_reader_has_no_ambient_or_fixture_fallback(controls, monkeypatch):
    en = replace(controls.load(), fixture_sha256=None)
    enrollment.os.environ.update(
        GITHUB_TOKEN="synthetic-ignored", GH_TOKEN="synthetic-ignored"
    )
    with pytest.raises(ReviewInputError, match="operator_read_token_required"):
        en.reader()
    enrollment.os.environ["REVIEWSENSEI_AUTOFIX_READ_TOKEN"] = (
        "synthetic-explicit-reader"
    )
    monkeypatch.setattr(
        enrollment.GitHubReader, "authenticated", lambda token: ("no-network", token)
    )
    assert en.reader() == ("no-network", "synthetic-explicit-reader")


def test_synthetic_reader_serves_only_get_and_existing_graphql_queries(controls):
    reader = controls.load().reader()
    for method, path, body in (
        ("PATCH", "/user", None),
        ("GET", "/user", {}),
        ("POST", "/graphql", {"query": "mutation update"}),
        ("POST", "/user", {"query": "query x"}),
    ):
        with pytest.raises(ReviewInputError, match="invalid_read"):
            reader.http.request(method, path, body=body)


def test_local_enrollment_never_confers_hosted_execution(controls):
    en = controls.load()
    runtime = SimpleNamespace(invoke=lambda action, root: controls.caps)
    source = controls.history.source
    for extra in ({"source": source}, {"runtime": runtime}):
        with pytest.raises(ReviewInputError, match="wrong_execution_environment"):
            en.session(**controls.subject, **extra)
    with pytest.raises(ReviewInputError, match="check_code_qualification"):
        en.session(**controls.subject, source=source, runtime=runtime)
    assert not controls.commands
