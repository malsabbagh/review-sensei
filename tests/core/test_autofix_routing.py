"""Resolve only selected Code capabilities. No credential or provider fixture required."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from review_sensei.autofix.routing import CodeGrant, resolve_code
from review_sensei.configuration import parse_configuration_text, resolve_inference
from review_sensei.diagnostics import (
    _diagnostic_provider_configuration,
    render_diagnostic,
)
from review_sensei.errors import ReviewInputError

ENABLED = "integrations:\n  autofix:\n    enabled: true\n"
SINGLE = "schema: 1\n" + ENABLED
SHARED = SINGLE + "routing:\n  default_profile: cloud-ollama\n"
CODEX = {
    "provider": "codex",
    "backend": "native-chatgpt",
    "configuration_sha256": "c" * 64,
    "model": "coding-model",
    "effort": "high",
    "context": "native-only",
    "keyed": True,
    "available": True,
    "reason": None,
}
CLAUDE = CODEX | {
    "provider": "claude-code",
    "model": "code:cloud",
    "backend": "ollama-cloud",
    "configuration_sha256": "d" * 64,
}


def caps(*rows, default=None):
    return {
        "schema": "sensei.autofix-capabilities/1",
        "version": "0.1.0a1",
        "platform": "linux",
        "profiles": list(rows),
        "default_provider": default,
    }


def choose(config, listing, *, reads, grant=None, **overrides):
    cfg = parse_configuration_text(config).autofix

    def authorize(identity):
        reads.append(identity.provider)
        auth = (
            "existing-native-account"
            if identity.provider == "codex"
            else "existing-ollama-account"
        )
        return grant or CodeGrant(
            identity.configuration_sha256,
            "linux",
            "local",
            auth,
            "remote",
            "native-only",
            True,
            True,
            1000,
            1200,
            65536,
        )

    return resolve_code(
        cfg,
        capabilities=lambda: listing,
        authorize=authorize,
        **(
            {"version": "0.1.0a1", "platform": "linux", "execution": "local", "now": 9}
            | overrides
        ),
    )


@pytest.mark.parametrize(
    "config,listing,expected,source",
    [
        (SINGLE, caps(CODEX), "codex", "sole-profile"),
        (SHARED, caps(CODEX, CLAUDE), "claude-code", "shared-profile"),
        (SHARED, caps(CLAUDE, CODEX, default="codex"), "codex", "code-default"),
        (
            SHARED + "  code:\n    profile: codex\n",
            caps(CLAUDE, CODEX, default="claude-code"),
            "codex",
            "code-override",
        ),
        (
            SHARED + "  code:\n    model: coding-model\n",
            caps(CLAUDE, CODEX, default="codex"),
            "codex",
            "code-default",
        ),
        (
            SHARED + "  code:\n    model: code:cloud\n",
            caps(CLAUDE, CODEX),
            "claude-code",
            "shared-profile",
        ),
        (
            SHARED + "  code:\n    profile: ollama-cloud\n",
            caps(CLAUDE, CODEX),
            "claude-code",
            "code-override",
        ),
    ],
)
def test_independent_precedence_and_no_unselected_account_reads(
    config, listing, expected, source
):
    reads = []
    selected = choose(config, listing, reads=reads)
    assert reads == [expected] and selected.selection == source
    parsed = parse_configuration_text(config)
    assert not parsed.decision.enabled
    assert selected.identity.provider == expected
    diagnostic = selected.diagnostic(parsed.autofix)
    assert (
        diagnostic["reported_model"]
        is diagnostic["independently_verified_model"]
        is None
    )
    assert diagnostic["cost"] is None and diagnostic["controller_submissions"] == 0
    assert diagnostic["constraints"]["attempt_seconds"] == 1200
    assert (
        diagnostic["model"]
        != resolve_inference(
            parsed, cli_provider="local-ollama", cli_model="qwen3.5:4b", environ={}
        ).model
    )


@pytest.mark.parametrize(
    "config,listing,reason",
    [
        ("schema: 1\n", caps(CODEX), "disabled"),
        (SINGLE, caps(CLAUDE, CODEX), "choose_routing_code_profile"),
        (
            SINGLE,
            caps(CODEX, CLAUDE | {"available": False, "reason": "missing"}),
            "choose_routing_code_profile",
        ),
        (SHARED, caps(CODEX), "profile_not_configured"),
        (SHARED, caps(CLAUDE, default="codex"), "profile_not_configured"),
        (SINGLE, caps(CODEX, default="muse"), "runtime_incompatible"),
        (
            SHARED + "  code:\n    model: another\n",
            caps(CLAUDE),
            "configure_selected_code_model",
        ),
        (SINGLE, caps(CODEX | {"keyed": False}), "check_configured_code_runtime"),
        (
            SINGLE,
            caps(CODEX | {"available": False, "reason": "missing"}),
            "check_configured_code_runtime",
        ),
        (
            SINGLE,
            caps(CODEX | {"backend": "existing-ollama-proxy"}),
            "transport_unqualified",
        ),
        (SINGLE, caps(CODEX | {"backend": None}), "transport_unqualified"),
        (SINGLE, caps(CODEX | {"effort": None}), "code_effort_unsupported"),
        (SINGLE, caps(CODEX | {"credential": "never-read"}), "capabilities_invalid"),
        (SINGLE, caps(CODEX, CODEX), "capabilities_invalid"),
        (SINGLE, caps(CODEX) | {"version": "unknown"}, "runtime_incompatible"),
        (SINGLE, caps(CODEX) | {"platform": "win32"}, "runtime_incompatible"),
        (SINGLE, caps(CODEX) | {"profiles": {}}, "runtime_incompatible"),
    ],
)
def test_unsupported_routes_stop_before_authorization(config, listing, reason):
    reads = []
    with pytest.raises(ReviewInputError, match=reason):
        choose(config, listing, reads=reads)
    assert not reads


@pytest.mark.parametrize(
    "change",
    [
        {"execution": "hosted"},
        {"authentication": "review-token"},
        {"inference": "local"},
        {"configuration_sha256": "0" * 64},
        {"context": "include"},
        {"qualified": False},
        {"platform": "darwin"},
        {"egress_allowed": False},
        {"expires_at": 9},
        {"attempt_seconds": 0},
        {"max_proposal_bytes": True},
    ],
)
def test_each_missing_or_stale_grant_holds_the_selected_role(change, operator_grant):
    reads = []
    with pytest.raises(ReviewInputError):
        choose(
            SINGLE, caps(CODEX), grant=replace(operator_grant, **change), reads=reads
        )
    assert reads == ["codex"]


@pytest.fixture
def operator_grant():
    return CodeGrant(
        "c" * 64,
        "linux",
        "local",
        "existing-native-account",
        "remote",
        "native-only",
        True,
        True,
        10,
        600,
        65536,
    )


@pytest.mark.parametrize("context", ["native-only", "include"])
@pytest.mark.parametrize("enrolled", ["native-only", "include"])
@pytest.mark.parametrize("egress", [True, False])
def test_remote_context_needs_exact_enrollment_and_separate_egress(
    operator_grant, context, enrolled, egress
):
    listing = caps(CODEX | {"context": context})
    grant = replace(operator_grant, context=enrolled, egress_allowed=egress)
    reads = []
    if context == enrolled and egress:
        selected = choose(SINGLE, listing, grant=grant, reads=reads)
        assert selected.grant.context == context
    else:
        reason = (
            "check_code_qualification" if context != enrolled else "code_egress_denied"
        )
        with pytest.raises(ReviewInputError) as caught:
            choose(SINGLE, listing, grant=grant, reads=reads)
        assert caught.value.diagnostic == "autofix_" + reason
    assert reads == ["codex"]


@pytest.mark.parametrize(
    "text",
    [
        "schema: 1\nrouting:\n  code:\n    model: example\n",
        SINGLE + "routing:\n  code:\n    base_url: example\n",
        SINGLE + "routing:\n  code:\n    profile: first\n",
        SINGLE + "routing:\n  code:\n    model: null\n",
        SINGLE + "routing:\n  code:\n    model: two words\n",
        SINGLE + "    mode: push\n",
        SINGLE + "    credential: unset\n",
        SINGLE.replace("enabled: true", "enabled: yes"),
        SINGLE.replace("enabled: true", "mode: apply"),
    ],
)
def test_repository_policy_never_selects_a_secret_or_command(text):
    with pytest.raises(ReviewInputError):
        parse_configuration_text(text)


@pytest.mark.parametrize(
    "value",
    [
        None,
        False,
        "profile",
        [],
        1.5,
        2**53,
        b"invalid",
        caps(1.5) | {"extra": True},
        {k: v for k, v in caps(1.5).items() if k != "version"},
        caps(CODEX) | {"profiles": {"unexpected": 1.5}},
        caps(1.5) | {"schema": "unsupported"},
    ],
)
def test_wrong_capability_root_reports_runtime_error_before_authorization(value):
    reads = []
    with pytest.raises(ReviewInputError) as caught:
        choose(SINGLE, value, reads=reads)
    assert caught.value.diagnostic == "autofix_code_runtime_incompatible"
    assert not reads


@pytest.mark.parametrize(
    "row",
    [
        None,
        "codex",
        [],
        *[{k: v for k, v in CODEX.items() if k != missing} for missing in CODEX],
        *[CODEX | {key: []} for key in CODEX],
        CODEX | {"model": {}},
        CODEX | {"effort": 1.5},
        CODEX | {"configuration_sha256": 2**53},
        CODEX | {"keyed": 1},
        CODEX | {"available": 0},
        CODEX | {"reason": "missing"},
        CODEX | {"available": False},
        {k: v for k, v in (CODEX | {"available": False}).items() if k != "reason"},
    ],
)
def test_malformed_rows_fail_validation_before_selection(row):
    reads = []
    with pytest.raises(ReviewInputError) as caught:
        choose(SINGLE, caps(row), reads=reads)
    assert caught.value.diagnostic == "autofix_code_capabilities_invalid"
    assert not reads


def test_code_disabled_is_lazy_and_legacy_review_remains_independent():
    def fail(*args):
        pytest.fail("unselected runtime or credential access")

    cfg = parse_configuration_text("schema: 1\n")
    with pytest.raises(ReviewInputError, match="disabled"):
        resolve_code(
            cfg.autofix,
            capabilities=fail,
            authorize=fail,
            version="0.1.0a1",
            platform="linux",
            execution="local",
            now=9,
        )
    assert (
        resolve_inference(
            cfg, cli_provider="local-ollama", cli_model="qwen3.5:4b", environ={}
        ).backend
        == "local-ollama"
    )


def test_plan_and_doctor_show_only_requested_code_without_runtime_or_credentials(
    tmp_path,
):
    cfg = tmp_path / "config"
    cfg.write_text(
        SHARED
        + "  code:\n    model: code:cloud\ndecision:\n  enabled: true\n  allow_remote: true\n  model: clef\ninference:\n  model: deepseek-v4.1-flash:cloud\n"
    )
    _, detail = _diagnostic_provider_configuration(
        config=cfg,
        profile=None,
        provider=None,
        base_url=None,
        allow_custom_endpoint=False,
        model=None,
        api_key_env=None,
        provider_mode=None,
    )
    assert detail["model"] == "deepseek-v4.1-flash:cloud"
    assert detail["decision"]["model"] == "clef"
    assert detail["autofix"]["model"] == "code:cloud"
    assert detail["autofix"]["eligibility"] == "requires-autofix-preflight"
    assert "requires-autofix-preflight" in render_diagnostic(
        {"provider_configuration": detail}
    )


@pytest.fixture
def fixture_listing():
    path = (
        Path(__file__).parents[1] / "fixtures/schemas/golden/autofix-capabilities.json"
    )
    return json.loads(path.read_text(encoding="utf-8"))


FIXTURE_GRANT = CodeGrant(
    configuration_sha256="b" * 64,
    platform="linux",
    execution="local",
    authentication="synthetic",
    inference="local",
    context="native-only",
    egress_allowed=False,
    qualified=True,
    expires_at=1000,
    attempt_seconds=60,
    max_proposal_bytes=65536,
)


@pytest.mark.parametrize("execution", ["local", "hosted"])
def test_keyed_golden_fixture_requires_separate_synthetic_enrollment(
    fixture_listing, execution
):
    reads = []
    grant = replace(FIXTURE_GRANT, execution=execution)
    selected = choose(
        SINGLE,
        fixture_listing,
        reads=reads,
        synthetic=True,
        grant=grant,
        execution=execution,
    )
    diagnostic = selected.diagnostic(parse_configuration_text(SINGLE).autofix)
    assert reads == ["codex"]
    assert selected.backend is None
    assert diagnostic["qualification"] == diagnostic["authentication"] == "synthetic"
    assert diagnostic["inference"] == "local" and not selected.grant.egress_allowed
    assert diagnostic["controller_submissions"] == 0
    assert (
        diagnostic["reported_model"]
        is diagnostic["independently_verified_model"]
        is None
    )
    reads.clear()
    with pytest.raises(ReviewInputError, match="code_transport_unqualified"):
        choose(SINGLE, fixture_listing, reads=reads, grant=grant, execution=execution)
    assert not reads


@pytest.mark.parametrize("marker", [1, 0, None, "true", [], {}])
def test_invalid_transport_marker_stops_before_capability_discovery(marker):
    def unexpected(*args):
        pytest.fail("invalid transport requested discovery or authorization")

    with pytest.raises(ReviewInputError) as caught:
        resolve_code(
            parse_configuration_text(SINGLE).autofix,
            capabilities=unexpected,
            authorize=unexpected,
            version="0.1.0a1",
            platform="linux",
            execution="local",
            now=9,
            synthetic=marker,
        )
    assert caught.value.diagnostic == "autofix_code_transport_unqualified"


@pytest.mark.parametrize("marker", [1, 0, None, "true"])
def test_synthetic_selection_requires_an_explicit_boolean(fixture_listing, marker):
    for listing in (fixture_listing, caps(CODEX)):
        reads = []
        with pytest.raises(ReviewInputError, match="code_transport_unqualified"):
            choose(SINGLE, listing, reads=reads, synthetic=marker, grant=FIXTURE_GRANT)
        assert not reads


@pytest.mark.parametrize(
    "row,grant,grant_read",
    [
        ({"keyed": False}, {}, False),
        ({"model": "coding-model"}, {}, False),
        ({"backend": "native-chatgpt"}, {}, False),
        ({"effort": "low"}, {}, False),
        ({"context": "include"}, {"context": "include"}, False),
        (
            {},
            {
                "authentication": "existing-native-account",
                "inference": "remote",
                "egress_allowed": True,
            },
            True,
        ),
        ({}, {"authentication": "existing-native-account"}, True),
        ({}, {"inference": "remote"}, True),
        ({}, {"egress_allowed": True}, True),
        ({}, {"configuration_sha256": "a" * 64}, True),
    ],
)
def test_synthetic_route_refuses_operator_or_drifted_fixture(
    fixture_listing, row, grant, grant_read
):
    fixture_listing["profiles"][0].update(row)
    reads = []
    with pytest.raises(ReviewInputError):
        choose(
            SINGLE,
            fixture_listing,
            reads=reads,
            synthetic=True,
            grant=replace(FIXTURE_GRANT, **grant),
        )
    assert reads == (["codex"] if grant_read else [])


def test_only_selected_route_needs_supported_effort():
    unavailable = CLAUDE | {
        "effort": None,
        "available": False,
        "reason": "autofix_effort_unsupported",
    }
    reads = []
    with pytest.raises(ReviewInputError, match="autofix_code_effort_unsupported"):
        choose(SINGLE, caps(unavailable), reads=reads)
    assert not reads
    selected = choose(SINGLE, caps(unavailable, CODEX, default="codex"), reads=reads)
    assert selected.identity.provider == "codex" and reads == ["codex"]


@pytest.mark.parametrize(
    "settings",
    [
        "routing:\n  code:\n    profile: codex\n",
        "integrations:\n  autofix:\n    mode: propose\n",
    ],
)
def test_staged_route_or_mode_requires_an_explicit_enabled_value(settings):
    with pytest.raises(
        ReviewInputError, match=r"integrations\.autofix\.enabled.*true or false"
    ):
        parse_configuration_text("schema: 1\n" + settings)


def test_disabled_configuration_can_retain_dormant_routing():
    text = (
        SHARED.replace("enabled: true", "enabled: false\n    mode: explicit")
        + "  code:\n    profile: codex\n"
    )
    assert not parse_configuration_text(text).autofix.enabled
    with pytest.raises(ReviewInputError, match="disabled"):
        choose(text, {}, reads=[])


def test_disabled_integration_still_validates_the_shared_default():
    text = SINGLE.replace("enabled: true", "enabled: false")
    assert parse_configuration_text(text).autofix.enabled is False
    with pytest.raises(ReviewInputError, match=r"routing\.default_profile"):
        parse_configuration_text(text + "routing:\n  default_profile: unknown\n")
