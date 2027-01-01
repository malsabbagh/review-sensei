"""Offline checks for the trusted hosted route, independent of the PR checkout."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import chdir
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest.mock import patch

from review_sensei_github.v6_fresh_analysis import (
    _load_trusted_configuration,
    compute_trusted_policy_and_config_digests,
    v6_provider_settings,
)
from review_sensei_github.v6_hosted_routing import bind_routes, workflow_plan_digest
from review_sensei_github.v6_trusted_routing import load_policy
from review_sensei_github.v6_workflow_event import _planning_environment

from review_sensei.configuration import parse_configuration_text, with_shared_routing
from review_sensei.errors import ReviewInputError
from review_sensei.hosted import plan_hosted_execution
from review_sensei.service import DEFAULT_STAGES
from tests.support.framed_response import framed_response

_NATIVE = "schema: 1\ninference:\n  backend: local-ollama\n  model: native-model\n"
_SHARED = """schema: 1
llm:
  tools:
    review:
      stages:
        primary:
          model: trusted-model
"""


def _policy_git(root, *args):
    return subprocess.check_output(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            *args,
        ],
        env={
            "PATH": os.defpath,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        },
        text=True,
        timeout=15,
    ).strip()


class TrustedHostedRoutingTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.policy = self.root / "trusted"
        self.policy.mkdir()
        self.head = self.root / "head"
        self.head.mkdir()
        (self.policy / ".reviewsensei.yml").write_text(_NATIVE, encoding="utf-8")
        (self.head / ".sensei.yml").write_text(
            _SHARED.replace("trusted-model", "head-model"), encoding="utf-8"
        )

    def plan(self):
        with chdir(self.head):
            configuration = _load_trusted_configuration(self.policy)
            return plan_hosted_execution(configuration, environ={})

    def test_shared_route_is_read_only_at_the_trusted_policy_root(self):
        (self.root / ".sensei.yml").write_text(
            _SHARED.replace("trusted-model", "parent-model"), encoding="utf-8"
        )
        self.assertEqual(self.plan().model, "native-model")
        (self.policy / ".sensei.yml").write_text(_SHARED, encoding="utf-8")
        self.assertEqual(self.plan().model, "trusted-model")

    def test_shared_policy_must_not_follow_a_link_into_the_head(self):
        (self.policy / ".sensei.yml").symlink_to(self.head / ".sensei.yml")
        with self.assertRaises(ReviewInputError):
            self.plan()

    def test_pin_checks_native_shared_presence_blob_bytes_and_actual_revision(self):
        _policy_git(self.policy, "init", "-q", "-b", "main")
        _policy_git(self.policy, "add", ".reviewsensei.yml")
        _policy_git(self.policy, "commit", "-qm", "Native")
        native = _policy_git(self.policy, "rev-parse", "HEAD")
        self.assertIsNone(load_policy(self.policy, revision=native).shared_routes)
        shared = self.policy / ".sensei.yml"
        shared.write_text(_SHARED, encoding="utf-8")
        with self.assertRaises(ReviewInputError):
            load_policy(self.policy, revision=native)
        _policy_git(self.policy, "add", ".sensei.yml")
        _policy_git(self.policy, "commit", "-qm", "Shared")
        pinned = _policy_git(self.policy, "rev-parse", "HEAD")
        with patch.dict(os.environ, {"V6_EXPECTED_POLICY_COMMIT": pinned}):
            self.assertEqual(self.plan().model, "trusted-model")
            shared.write_text(_SHARED + "# different bytes\n", encoding="utf-8")
            with self.assertRaises(ReviewInputError):
                self.plan()
            shared.unlink()
            with self.assertRaises(ReviewInputError):
                self.plan()
        shared.write_text(_SHARED, encoding="utf-8")
        for revision in (native, "HEAD", "", "f" * 40, "a" * 41):
            with self.subTest(revision=revision), self.assertRaises(ReviewInputError):
                load_policy(self.policy, revision=revision)
        (self.policy / ".reviewsensei.yml").write_text("schema: 1\n", encoding="utf-8")
        with self.assertRaises(ReviewInputError):
            load_policy(self.policy, revision=pinned)

    def test_nonregular_and_unbounded_shared_input_fail_closed(self):
        path = self.policy / ".sensei.yml"
        for data in (
            b"\xff",
            b"x" * 65_537,
            b"schema: 1\nllm:\n  secret: private-marker\n",
        ):
            path.write_bytes(data)
            with self.assertRaises(ReviewInputError) as held:
                self.plan()
            self.assertNotIn("private-marker", str(held.exception))
        path.unlink()
        path.mkdir()
        with self.assertRaises(ReviewInputError):
            self.plan()


_OPENAI = """schema: 1
inference:
  backend: openai-compatible
  model: gpt-5.1
"""

_DECISION = """decision:
  enabled: true
  provider: openai
  allow_remote: true
  model: synthetic-decision
  api_key_env: OPENAI_API_KEY
"""

_OLLAMA_CLI_DECISION = """decision:
  enabled: true
  provider: ollama-cli
  model: synthetic-classifier
"""


class ObservedEnvironment(dict):
    """Record attempted credential probes without providing any ambient values."""

    def __init__(self, **fields):
        super().__init__(fields)
        self.lookups = []

    def __getitem__(self, name):
        if name.endswith("_KEY"):
            self.lookups.append(name)
        return super().__getitem__(name)

    def __contains__(self, name):
        if isinstance(name, str) and name.endswith("_KEY"):
            self.lookups.append(name)
        return super().__contains__(name)

    def get(self, name, default=None):
        try:
            return self[name]
        except KeyError:
            return default


_GATEWAY = (
    _OPENAI
    + """advanced:
  endpoint:
    base_url: https://gateway.example.invalid/v1
    allow_custom_endpoint: true
    credential_env: OPENAI_COMPATIBLE_API_KEY
"""
)


class HostedChatRouteTest(unittest.TestCase):
    def setUp(self):
        self.environment = ObservedEnvironment(
            OPENAI_API_KEY="synthetic-first-party",
            OPENAI_COMPATIBLE_API_KEY="synthetic-gateway",
            OPENAI_BASE_URL="https://untrusted.invalid/v1",
        )
        self.enterContext(patch.object(os, "environ", self.environment))

    def resolve(self, text, **options):
        return v6_provider_settings(
            parse_configuration_text(text), stages=(), **options
        )

    def test_literal_identity_and_origin_are_frozen_before_credential_access(self):
        from urllib.request import HTTPRedirectHandler

        from review_sensei.errors import ProviderError
        from review_sensei.models import ProviderRequest
        from review_sensei.providers.registry import default_registry

        identities = set()
        for policy, selector, host, key, wire_cap in (
            (
                _OPENAI,
                "openai-compatible",
                "api.openai.com",
                "OPENAI_API_KEY",
                "max_completion_tokens",
            ),
            (
                _OPENAI.replace("openai-compatible", "openai"),
                "openai",
                "api.openai.com",
                "OPENAI_API_KEY",
                "max_completion_tokens",
            ),
            (
                _GATEWAY,
                "openai-compatible",
                "gateway.example.invalid",
                "OPENAI_COMPATIBLE_API_KEY",
                "max_tokens",
            ),
        ):
            with self.subTest(selector=selector, host=host):
                self.environment.lookups.clear()
                planning = ObservedEnvironment(**_planning_environment())
                planned = bind_routes(
                    parse_configuration_text(policy),
                    environ=planning,
                    stages=(),
                )
                digest = workflow_plan_digest(planned)
                self.assertEqual(planning.lookups, [])
                self.assertEqual(self.environment.lookups, [])
                identities.add(digest)
                plan, settings = self.resolve(policy, expected_plan_sha=digest)
                self.assertEqual(self.environment.lookups, [key])
                self.assertEqual(
                    settings.api_key, dict.__getitem__(self.environment, key)
                )
                self.assertEqual(plan.route("primary").credential, key)
                self.assertFalse(plan.decision.enabled)
                self.assertEqual(settings.name, selector)
                self.assertTrue(settings.require_chat_metadata)
                provider = default_registry().create(settings)
                self.assertEqual(provider.name, selector)
                encoded = provider.encode_request(ProviderRequest(prompt="synthetic"))
                self.assertEqual(
                    encoded.endpoint, f"https://{host}/v1/chat/completions"
                )
                self.assertEqual(json.loads(encoded.body)[wire_cap], 32768)
                # Keep the real registry, credential selection and HTTP headers.
                # Replace only the final send with a socket-free response.
                reply = {
                    "model": settings.model,
                    "choices": [
                        {
                            "message": {"role": "assistant", "content": "ok"},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 3,
                        "completion_tokens": 1,
                        "total_tokens": 4,
                    },
                }

                def received(*args, **kwargs):
                    return framed_response(json.dumps(reply).encode())

                with patch.object(
                    provider._safe_opener, "open", side_effect=received
                ) as send:
                    result = provider.complete(ProviderRequest(prompt="synthetic"))
                self.assertEqual(result.provider, selector)
                send.assert_called_once()
                request = send.call_args.args[0]
                self.assertEqual(request.full_url, encoded.endpoint)
                sent = json.loads(request.data)
                self.assertEqual(
                    {
                        key: sent[key]
                        for key in ("max_tokens", "max_completion_tokens")
                        if key in sent
                    },
                    {wire_cap: 32768},
                )
                self.assertEqual(
                    request.get_header("Authorization"), f"Bearer {settings.api_key}"
                )
                del reply["usage"]
                with (
                    patch.object(
                        provider._safe_opener,
                        "open",
                        side_effect=received,
                    ),
                    self.assertRaisesRegex(ProviderError, "token accounting"),
                ):
                    provider.complete(ProviderRequest(prompt="synthetic"))
                redirect = next(
                    h
                    for h in provider._safe_opener.handlers
                    if isinstance(h, HTTPRedirectHandler)
                )
                with self.assertRaisesRegex(ProviderError, "redirected"):
                    redirect.redirect_request(
                        request, None, 307, "", {}, "https://elsewhere.invalid/v1"
                    )
        self.assertEqual(len(identities), 3)

    def test_real_opener_refuses_a_redirect_before_a_second_connection(self):
        import io
        from unittest.mock import Mock

        from review_sensei.errors import ProviderError
        from review_sensei.models import ProviderRequest
        from review_sensei.providers.registry import default_registry
        from review_sensei.providers.transport import _CancellationSafeHTTPSConnection

        for policy, host in (
            (_OPENAI.replace("openai-compatible", "openai"), "api.openai.com"),
            (_OPENAI, "api.openai.com"),
            (_GATEWAY, "gateway.example.invalid"),
        ):
            for status in (302, 307, 308):
                destinations = []
                sock = Mock()
                sock.makefile.return_value = io.BytesIO(
                    f"HTTP/1.1 {status} Redirect\r\n".encode("ascii")
                    + b"Location: https://elsewhere.invalid/v1/chat/completions\r\n"
                    + b"Content-Length: 0\r\n\r\n"
                )

                def connect(connection):
                    destinations.append(connection.host)
                    self.assertEqual(destinations, [host])
                    connection.sock = sock

                # Preserve urllib's request, response and redirect handlers.
                # Only the HTTPS connection receives a synthetic socket.
                with (
                    self.subTest(host=host, status=status),
                    patch("urllib.request.getproxies", return_value={}),
                    patch(
                        "socket.getaddrinfo",
                        side_effect=AssertionError("unexpected DNS"),
                    ),
                    patch.object(_CancellationSafeHTTPSConnection, "connect", connect),
                ):
                    _, settings = self.resolve(policy)
                    provider = default_registry().create(settings)
                    with self.assertRaisesRegex(ProviderError, "redirected"):
                        provider.complete(ProviderRequest(prompt="synthetic"))
                    self.assertEqual(destinations, [host])
                    self.assertTrue(sock.sendall.called)

    def test_legacy_flag_never_grants_gateway_authority(self):
        legacy = bind_routes(parse_configuration_text(_OPENAI), stages=(), environ={})
        original = workflow_plan_digest(replace(legacy, allow_custom_endpoint=True))
        with self.assertRaises(ReviewInputError):
            self.resolve(
                _OPENAI,
                allow_custom_endpoint=True,
                journal_plan_sha=workflow_plan_digest(legacy),
            )
        self.assertEqual(self.environment.lookups, [])
        plan, settings = self.resolve(
            _OPENAI, allow_custom_endpoint=True, journal_plan_sha=original
        )
        self.assertFalse(plan.allow_custom_endpoint)
        self.assertFalse(settings.allow_custom_endpoint)
        self.assertEqual(settings.base_url, "https://api.openai.com/v1")
        self.assertEqual(self.environment.lookups, ["OPENAI_API_KEY"])

    def test_untrusted_origin_or_selector_never_probes_a_credential(self):
        first = _OPENAI.replace("openai-compatible", "openai")
        gateway_key = "OPENAI_COMPATIBLE_API_KEY"
        for policy, opts in (
            (_GATEWAY.replace(gateway_key, "OPENAI_API_KEY"), {}),
            (_GATEWAY.replace("    credential_env: " + gateway_key, ""), {}),
            (_GATEWAY.replace(gateway_key, "OLLAMA_API_KEY"), {}),
            (_GATEWAY.replace("gateway.example.invalid", "api.openai.com"), {}),
            (_GATEWAY.replace("gateway.example.invalid", "api.openai.com:8443"), {}),
            (
                _GATEWAY.replace(
                    "gateway.example.invalid", "user@gateway.example.invalid"
                ),
                {},
            ),
            (
                _GATEWAY.replace(
                    "gateway.example.invalid/v1", "gateway.example.invalid/v1?"
                ),
                {},
            ),
            (_GATEWAY.replace("https://", "http://"), {}),
            (
                _GATEWAY.replace(
                    "allow_custom_endpoint: true", "allow_custom_endpoint: false"
                ),
                {},
            ),
            (_GATEWAY + _DECISION, {}),
            (_GATEWAY.replace("openai-compatible", "openai"), {}),
            (_GATEWAY, {"provider_base_url": "https://other.invalid/v1"}),
            (first, {"allow_custom_endpoint": True}),
            (
                _OPENAI,
                {
                    "provider_base_url": "https://other.invalid/v1",
                    "allow_custom_endpoint": True,
                },
            ),
        ):
            with (
                self.subTest(policy=policy, options=opts),
                self.assertRaises(ReviewInputError),
            ):
                self.resolve(policy, **opts)
        gateway = bind_routes(parse_configuration_text(_GATEWAY), environ={}, stages=())
        with self.assertRaises(ReviewInputError):
            self.resolve(
                _GATEWAY.replace("gateway.example.invalid", "changed.invalid"),
                journal_plan_sha=workflow_plan_digest(gateway),
            )
        self.environment.update(
            SENSEI_REVIEW_PRIMARY_PROVIDER="openai",
            REVIEWSENSEI_PROVIDER="openai-compatible",
        )
        with self.assertRaises(ReviewInputError) as conflict:
            self.resolve(first)
        self.assertEqual(conflict.exception.diagnostic, "llm_route_conflict")
        self.assertEqual(self.environment.lookups, [])

    def test_gateway_rejects_first_party_idna_host_before_lookup(self):
        # Ideographic full stops map to DNS label separators under IDNA.
        host = "api\u3002openai\u3002com"
        self.assertEqual(host.encode("idna"), b"api.openai.com")
        for name, diagnostic in (
            (host, "llm_route_incompatible"),
            (host + ".", "v6_invalid_provider_endpoint"),
        ):
            with self.subTest(trailing_dot=name.endswith(".")):
                policy = _GATEWAY.replace("gateway.example.invalid", name)
                config = parse_configuration_text(policy)
                planning = ObservedEnvironment(**_planning_environment())
                with self.assertRaises(ReviewInputError) as preview:
                    plan_hosted_execution(config, environ=self.environment)
                with self.assertRaises(ReviewInputError) as planner:
                    bind_routes(config, stages=(), environ=planning)
                with self.assertRaises(ReviewInputError) as workflow:
                    self.resolve(policy)
                self.assertEqual(preview.exception.diagnostic, diagnostic)
                self.assertEqual(planner.exception.diagnostic, diagnostic)
                self.assertEqual(
                    workflow.exception.diagnostic, preview.exception.diagnostic
                )
                self.assertEqual(planning.lookups, [])
                self.assertEqual(self.environment.lookups, [])

    def test_host_preview_and_workflow_reject_unsupported_gateway_keys_before_lookup(
        self,
    ):
        for key in ("GATEWAY_KEY", "OPENAI_API_KEY", "OLLAMA_API_KEY"):
            self.environment.lookups.clear()
            config = parse_configuration_text(
                _GATEWAY.replace("OPENAI_COMPATIBLE_API_KEY", key)
            )
            with self.subTest(key=key):
                planning = ObservedEnvironment(**_planning_environment())
                with self.assertRaises(ReviewInputError) as preview:
                    plan_hosted_execution(config, environ=self.environment)
                with self.assertRaises(ReviewInputError) as workflow:
                    bind_routes(config, stages=(), environ=planning)
                self.assertEqual(
                    preview.exception.diagnostic, "v6_undeclared_provider_credential"
                )
                self.assertEqual(
                    workflow.exception.diagnostic, preview.exception.diagnostic
                )
                self.assertEqual(planning.lookups, [])
                self.assertEqual(self.environment.lookups, [])

    def test_missing_gateway_key_never_falls_back_to_first_party(self):
        del self.environment["OPENAI_COMPATIBLE_API_KEY"]
        with self.assertRaises(ReviewInputError) as missing:
            self.resolve(_GATEWAY)
        self.assertEqual(missing.exception.diagnostic, "v6_missing_provider_credential")
        self.assertEqual(self.environment.lookups, ["OPENAI_COMPATIBLE_API_KEY"])


class HostedRoleAdmissionTest(unittest.TestCase):
    def setUp(self):
        self.base = parse_configuration_text(_OPENAI + _DECISION)
        self.stage = replace(
            DEFAULT_STAGES[0], name="Fixture stage", id="fixture-stage"
        )
        self.environment = ObservedEnvironment(
            OPENAI_API_KEY="synthetic-selected-only",
            OPENROUTER_API_KEY="synthetic-unselected",
            OLLAMA_API_KEY="synthetic-ollama",
            SENSEI_REVIEW_PRIMARY_REASONING="medium",
            SENSEI_REVIEW_DECISION_MODEL="synthetic-independent",
            SENSEI_STAGE_ROUTES=json.dumps(
                {
                    "review": {
                        "primary-fixture-stage": {
                            "model": "gpt-5.1",
                            "reasoning": "off",
                        },
                        "reply": {"model": "reply-model"},
                        "reassessment": {"model": "assessment-model"},
                        "prior-verification": {"model": "prior-model"},
                        "evidence-verification": {"model": "evidence-model"},
                        "finding-equivalence": {"model": "equivalence-model"},
                    }
                }
            ),
        )
        self.enterContext(patch.object(os, "environ", self.environment))

    def bind(self):
        return bind_routes(
            self.base, environ=_planning_environment(), stages=(self.stage,)
        )

    def resolve(self, **kwargs):
        return v6_provider_settings(self.base, stages=(self.stage,), **kwargs)

    def test_operational_overrides_bind_named_stage_and_wire_independently(self):
        self.environment.update(
            SENSEI_MAX_OUTPUT_TOKENS="8192",
            SENSEI_REVIEW_MAX_RETRIES="0",
            SENSEI_REVIEW_PRIMARY_MAX_OUTPUT_TOKENS="32768",
            SENSEI_REVIEW_PRIMARY_TIMEOUT_SECONDS="70",
            SENSEI_REVIEW_REPLY_MAX_OUTPUT_TOKENS="provider_default",
            SENSEI_STAGE_ROUTES=json.dumps(
                {
                    "review": {
                        "primary-fixture-stage": {
                            "max_output_tokens": 40000,
                            "max_calls": 3,
                        },
                        "reassessment": {"max_calls": 1, "timeout_seconds": 30},
                    }
                }
            ),
        )
        plan = self.bind()
        self.assertEqual(plan.route("primary").limits.wire_output_tokens, 32768)
        self.assertIsNone(plan.route("reply").limits.wire_output_tokens)
        self.assertEqual(plan.route("reassessment").limits.max_calls, 1)
        self.assertEqual(plan.route("reassessment").limits.timeout_seconds, 30)
        self.assertEqual(plan.route("primary-fixture-stage").limits.max_retries, 0)
        self.assertEqual(
            plan.route("primary-fixture-stage").limits.source("max_calls"),
            "SENSEI_STAGE_ROUTES.review.primary-fixture-stage.max_calls",
        )
        self.assertEqual(
            plan.stage_options()["stage_limits"]["Fixture stage"].max_calls, 3
        )
        digest = workflow_plan_digest(plan)
        _, primary = self.resolve(expected_plan_sha=digest)
        self.assertEqual(primary.max_output_tokens, 32768)
        self.assertEqual(primary.timeout_seconds, 70)
        self.assertIsNone(plan.settings_for("reply", primary).wire_output_tokens)
        self.assertEqual(
            plan.settings_for("reassessment", primary).max_output_tokens, 8192
        )
        self.environment["SENSEI_REVIEW_PRIMARY_MAX_OUTPUT_TOKENS"] = "8192"
        self.assertNotEqual(workflow_plan_digest(self.bind()), digest)
        with self.assertRaisesRegex(ReviewInputError, "plan changed"):
            self.resolve(expected_plan_sha=digest)

    def test_unsupported_role_and_malformed_operational_overrides_are_rejected(self):
        for role, fields in (
            ("decision", {"max_output_tokens": 8192}),
            ("reply", {"max_calls": False}),
            ("reassessment", {"max_retries": -1}),
            ("primary", {"timeout_seconds": 0}),
        ):
            with self.subTest(role=role, fields=fields):
                self.environment["SENSEI_STAGE_ROUTES"] = json.dumps(
                    {"review": {role: fields}}
                )
                with self.assertRaises(ReviewInputError):
                    self.bind()
        self.assertEqual(self.environment.lookups, [])

    def test_independent_routes_bind_one_origin_and_only_the_selected_reference(self):
        plan = self.bind()
        self.assertEqual(self.environment.lookups, [])
        self.assertTrue(all(role.credential == "OPENAI_API_KEY" for role in plan.roles))
        self.assertEqual(plan.route("primary").effort, "medium")
        self.assertIsNotNone(plan.route("primary").catalog_sha256)
        self.assertEqual(plan.route("decision").provider, "openai")
        self.assertEqual(plan.decision.model, "synthetic-independent")
        self.assertEqual(plan.route("finding-equivalence").model, "equivalence-model")
        self.assertEqual(
            plan.stage_options(),
            {
                "stage_models": {"Fixture stage": "gpt-5.1"},
                "stage_efforts": {"Fixture stage": "none"},
            },
        )
        self.assertEqual(plan.route("primary-fixture-stage").reasoning, "off")
        with self.assertRaises(FrozenInstanceError):
            plan.route("primary").model = "mutated"
        frozen = workflow_plan_digest(plan)
        actual, settings = self.resolve(expected_plan_sha=frozen)
        self.assertEqual(self.environment.lookups, ["OPENAI_API_KEY"])
        self.assertEqual(workflow_plan_digest(actual), frozen)
        self.assertEqual(settings.reasoning_effort, "medium")
        self.assertTrue(settings.freeze_model)
        for role, model in (
            ("reply", "reply-model"),
            ("reassessment", "assessment-model"),
            ("prior-verification", "prior-model"),
            ("evidence-verification", "evidence-model"),
        ):
            other = actual.settings_for(role, settings)
            self.assertEqual(other.model, model)
            self.assertEqual(other.base_url, settings.base_url)
            self.assertIsNone(other.reasoning_effort)
            self.assertTrue(other.freeze_model)
        with self.assertRaises(ReviewInputError):
            actual.settings_for("decision", settings)
        self.assertNotIn("synthetic-selected-only", repr(actual))
        self.assertNotIn("synthetic-unselected", str(actual.to_dict()))

    def test_profile_cannot_switch_a_hosted_stage_after_admission(self):
        with self.assertRaises(ReviewInputError):
            v6_provider_settings(
                self.base,
                stages=(replace(self.stage, provider_profile="local-private"),),
            )
        self.assertEqual(self.environment.lookups, [])

    def test_shadow_identity_is_separate_from_real_replay(self):
        standard = parse_configuration_text(_OPENAI + _DECISION)
        shadow = parse_configuration_text(
            _OPENAI + _DECISION + "  verdict_mode: shadow\n"
        )

        def scope(config):
            plan = bind_routes(config, stages=(), environ={})
            return workflow_plan_digest(
                plan
            ), compute_trusted_policy_and_config_digests(
                config, stages=(), bound_plan=plan
            )

        real_plan, real = scope(standard)
        shadow_plan, real_with_shadow = scope(shadow)
        self.assertNotEqual(real_plan, shadow_plan)
        self.assertEqual(real, real_with_shadow)
        self.assertEqual(self.environment.lookups, [])

    def test_frozen_primary_named_stage_and_verification_wire(self):
        from review_sensei.models import ProviderRequest
        from review_sensei.providers.registry import default_registry
        from review_sensei.providers.routing import bind_stage_providers

        plan, settings = self.resolve()
        registry = default_registry()
        primary, named = bind_stage_providers(
            registry=registry,
            settings=settings,
            stages=(self.stage,),
            **plan.stage_options(),
        )
        request = ProviderRequest(prompt="synthetic", model="untrusted-model")
        for role, provider, effort in (
            ("primary", primary, "medium"),
            ("primary-fixture-stage", named[self.stage.name], "none"),
            (
                "prior-verification",
                registry.create(plan.settings_for("prior-verification", settings)),
                None,
            ),
            (
                "evidence-verification",
                registry.create(plan.settings_for("evidence-verification", settings)),
                None,
            ),
        ):
            with self.subTest(role=role):
                body = json.loads(provider.encode_request(request).body)
                self.assertEqual(body["model"], plan.route(role).model)
                self.assertEqual(body.get("reasoning_effort"), effort)
                self.assertNotIn("synthetic-selected-only", str(body))
        self.assertEqual(self.environment.lookups, ["OPENAI_API_KEY"])

    def test_native_decision_wire_keeps_protocol_and_selected_credential(self):
        self._assert_decision_wire("openai-compatible")

    def test_first_party_chat_does_not_replace_the_native_decision_protocol(self):
        self.environment.update(
            SENSEI_REVIEW_PRIMARY_PROVIDER="openai",
            SENSEI_REVIEW_PRIMARY_MODEL="gpt-5.1",
        )
        self._assert_decision_wire("openai")

    def _assert_decision_wire(self, expected):
        from tests.core import test_review_decision_adapters as fixtures

        plan, settings = self.resolve()
        self.assertEqual(settings.name, expected)
        self.assertEqual(settings.reasoning_effort, "medium")
        decision = plan.decision
        wire = fixtures.Wire(
            {
                "model": decision.model,
                "answers": [
                    {
                        "type": "choice",
                        "name": "concern",
                        "choice": "uncertain",
                        "confidence": 0.6,
                        "probabilities": [
                            {"value": "behavioral_defect", "probability": 0.25},
                            {"value": "uncertain", "probability": 0.75},
                        ],
                    }
                ],
                "usage": {"input_tokens": 23, "output_tokens": 7},
            }
        )
        provider = fixtures.decision.OpenAIDecisionProvider(
            decision, key=settings.api_key, opener=wire
        )
        request = fixtures.request_for(decision)
        execution = fixtures.DecisionExecution(
            fixtures.ResourceBudgetTracker(fixtures.ResourceBudget.create()),
            decision,
            16,
        )
        result = provider.evaluate(request, execution)
        self.assertEqual(result.request_sha256, request.digest())
        [(sent, _)] = wire.requests
        self.assertEqual(sent.full_url, "https://api.openai.com/v1/decisions")
        self.assertEqual(
            sent.get_header("Authorization"), "Bearer synthetic-selected-only"
        )
        payload = json.loads(sent.data)
        self.assertEqual(set(payload), {"model", "input", "questions"})
        self.assertEqual(payload["model"], "synthetic-independent")
        self.assertNotIn("synthetic-selected-only", str(payload))
        self.assertEqual(self.environment.lookups, ["OPENAI_API_KEY"])

    def test_plan_replay_and_configuration_digest_bind_the_same_resolved_roles(self):
        initial = self.bind()

        def scope():
            return compute_trusted_policy_and_config_digests(
                self.base, environ=self.environment, stages=(self.stage,)
            )

        original = scope()
        self.assertEqual(
            original,
            compute_trusted_policy_and_config_digests(
                self.base, bound_plan=initial, stages=(self.stage,)
            ),
        )
        for name, value in (
            ("SENSEI_REVIEW_PRIMARY_REASONING", "high"),
            ("SENSEI_REVIEW_DECISION_MODEL", "another-decision"),
            ("SENSEI_STAGE_ROUTES", '{"review":{"reply":{"model":"new-reply"}}}'),
        ):
            with self.subTest(name=name), patch.dict(self.environment, {name: value}):
                self.assertNotEqual(
                    workflow_plan_digest(self.bind()), workflow_plan_digest(initial)
                )
                self.assertNotEqual(scope()[1], original[1])
                for which in ("expected_plan_sha", "journal_plan_sha"):
                    with self.assertRaises(ReviewInputError) as caught:
                        self.resolve(**{which: workflow_plan_digest(initial)})
                    self.assertEqual(
                        caught.exception.diagnostic, "v6_workflow_plan_changed"
                    )
        self.assertEqual(self.environment.lookups, [])
        self.assertNotEqual(
            workflow_plan_digest(initial, policy_commit="a" * 40),
            workflow_plan_digest(initial, policy_commit="b" * 40),
        )

    def test_all_supplied_plan_identities_must_agree_before_key_lookup(self):
        digest = workflow_plan_digest(self.bind())
        for unexpected in ("", "0" * 64):
            with (
                self.subTest(expected=unexpected),
                patch.dict(self.environment, {"V6_EXPECTED_PLAN_SHA": unexpected}),
                self.assertRaises(ReviewInputError),
            ):
                self.resolve(expected_plan_sha=digest, journal_plan_sha=digest)
        self.assertEqual(self.environment.lookups, [])

    def test_declared_but_mismatched_review_credential_is_not_authority(self):
        settings = (
            _OPENAI + "advanced:\n  endpoint:\n    credential_env: OLLAMA_API_KEY\n"
        )
        with self.assertRaises(ReviewInputError) as caught:
            v6_provider_settings(
                parse_configuration_text(settings), stages=(self.stage,)
            )
        self.assertEqual(
            caught.exception.diagnostic, "v6_undeclared_provider_credential"
        )
        self.assertEqual(self.environment.lookups, [])

    def test_unknown_conflicting_oversized_and_malformed_fields_stop_before_key_lookup(
        self,
    ):
        for candidate in (
            '{"review":{"primary-unregistered":{"model":"other"}}}',
            '{"review":{"unknown":{"model":"other"}}}',
            '{"review":{"primary":{"model":"first","model":"second"}}}',
            '{"review":{"primary":{"credential_env":"private-marker"}}}',
            '{"review":{"primary":{"base_url":"private-marker"}}}',
            '{"review":{"primary":{"model":false}}}',
            '{"review":{"primary":{"reasoning":"off"}}}',
            '{"review":{"decision":{"provider":"openrouter","model":"other"}}}',
            '{"review":{"decision":{"reasoning":"high"}}}',
            '{"review":{"decision-shadow":{"model":"other"}}}',
            '{"review":{"reply":{"provider":"local-ollama","model":"other"}}}',
            '{"review":{"reply":{"model":"sk-private-marker"}}}',
            '{"review":{"reply":{"provider":"private-marker"}}}',
            "\u2003" * 6000 + "{}",
            json.dumps({"qa": {f"stage-{i}": {"model": "test"} for i in range(65)}}),
            "[]",
            "{",
            " " * 16_385,
            '{"review":' + "[" * 1200,
        ):
            with (
                self.subTest(candidate=candidate[:70]),
                patch.dict(self.environment, {"SENSEI_STAGE_ROUTES": candidate}),
            ):
                with self.assertRaises(ReviewInputError) as caught:
                    self.resolve()
                self.assertNotIn("private-marker", str(caught.exception))
                self.assertEqual(self.environment.lookups, [])

    def test_untrusted_routes_cannot_grant_a_role_or_change_credentials(self):
        for policy in (
            _OPENAI,
            _OPENAI + _DECISION.replace("OPENAI_API_KEY", "OPENROUTER_API_KEY"),
            _OPENAI + _DECISION.replace("provider: openai", "provider: cloud-ollama"),
            _OPENAI
            + _DECISION.replace(
                "api_key_env: OPENAI_API_KEY", "api_key_env: PRIVATE_KEY"
            ),
        ):
            with self.subTest(policy=policy), self.assertRaises(ReviewInputError):
                v6_provider_settings(
                    parse_configuration_text(policy), stages=(self.stage,)
                )
        with patch.dict(self.environment, {"OPENAI_API_KEY": ""}):
            with self.assertRaises(ReviewInputError) as held:
                self.resolve()
        self.assertEqual(held.exception.diagnostic, "v6_missing_provider_credential")
        self.assertEqual(self.environment.lookups, ["OPENAI_API_KEY"])

    def test_named_stage_source_is_registered_and_alias_conflicts_are_refused(self):
        other = replace(self.stage, name="Other", id="fixture_stage")
        for stages in (
            (),
            (self.stage, other),
            (self.stage, self.stage),
            (self.stage, replace(self.stage, id="other")),
        ):
            with self.assertRaises(ReviewInputError):
                v6_provider_settings(self.base, stages=stages)
        with (
            patch.dict(
                self.environment,
                {
                    "SENSEI_REVIEW_PRIMARY_MODEL": "first",
                    "REVIEWSENSEI_MODEL": "second",
                },
            ),
            self.assertRaises(ReviewInputError),
        ):
            self.resolve()
        self.assertEqual(self.environment.lookups, [])

    def test_caller_map_has_bounded_precedence_and_ignores_ambient_names(self):
        config = with_shared_routing(parse_configuration_text(_NATIVE), _SHARED)
        source = {
            "SENSEI_MODEL": "global-model",
            "SENSEI_REVIEW_MODEL": "review-model",
            "SENSEI_REVIEW_PRIMARY_MODEL": "primary-model",
            "SENSEI_REVIEW_PRIMARY_FIXTURE_STAGE_MODEL": "ambient-model",
            "SENSEI_STAGE_ROUTES": '{"review":{"primary-fixture-stage":{"model":"named-model"}}}',
        }

        def snapshot():
            return bind_routes(config, stages=(self.stage,), environ=source)

        self.assertEqual(snapshot().route("primary-fixture-stage").model, "named-model")
        for key, expected in (
            ("SENSEI_REVIEW_PRIMARY_MODEL", "primary-model"),
            ("SENSEI_REVIEW_MODEL", "review-model"),
            ("SENSEI_MODEL", "global-model"),
        ):
            self.assertEqual(snapshot().model, expected)
            source.pop(key)
        self.assertEqual(snapshot().model, "trusted-model")
        source.pop("SENSEI_STAGE_ROUTES")
        self.assertEqual(snapshot().named_stages, ())


class HostedStandaloneOllamaCLIAdmissionTest(unittest.TestCase):
    def test_bound_v6_holds_ollama_cli_review_and_decision_before_key_lookup(self):
        for role, raw in (
            ("review", _NATIVE.replace("local-ollama", "ollama-cli")),
            ("decision", _NATIVE + _OLLAMA_CLI_DECISION),
        ):
            config = parse_configuration_text(raw)
            environ = ObservedEnvironment(OLLAMA_API_KEY="synthetic-only")
            with (
                self.subTest(role=role),
                self.assertRaises(ReviewInputError) as held,
            ):
                bind_routes(config, stages=(), environ=environ)
            self.assertEqual(held.exception.diagnostic, "llm_route_incompatible")
            self.assertEqual(environ.lookups, [])

    def test_native_cli_decision_holds_before_selected_cloud_review_key(self):
        cloud_review = """schema: 1
inference:
  backend: cloud-ollama
  model: synthetic-review:cloud
"""
        environ = ObservedEnvironment(OLLAMA_API_KEY="synthetic-only")
        with patch.object(os, "environ", environ):
            with self.assertRaises(ReviewInputError) as held:
                v6_provider_settings(
                    parse_configuration_text(cloud_review + _OLLAMA_CLI_DECISION),
                    stages=(),
                )
            self.assertEqual(held.exception.diagnostic, "llm_route_incompatible")
            self.assertEqual(environ.lookups, [])

            plan, settings = v6_provider_settings(
                parse_configuration_text(cloud_review), stages=()
            )
        self.assertEqual(plan.backend, "cloud-ollama")
        self.assertEqual(plan.credential_env, "OLLAMA_API_KEY")
        self.assertEqual(settings.api_key, "synthetic-only")
        self.assertEqual(environ.lookups, ["OLLAMA_API_KEY"])


class HostedRoutingWireTest(unittest.TestCase):
    def test_retained_verify_with_role_overrides_never_requires_inference(self):
        from tests.github import test_v6_operation_provider_routes as operations

        case = operations.InstalledOperationProviderRoutesTest()
        route = next(r for r in operations.ROUTES if r.backend == "openai-compatible")
        with case.fixture(route, "issue_comment") as (h, requests):
            h.source_comment.update(id=460, body="@reviewsensei verify")
            for key in operations.KEYS:
                del os.environ[key]
            os.environ["SENSEI_REVIEW_REPLY_MODEL"] = "new-reply"
            h._seed_review_envelope_and_thread(comments=())
            plan = case.plan(h, "issue_comment")
            os.environ["V6_EXPECTED_PLAN_SHA"] = plan["plan_sha"]
            with (
                patch(
                    "review_sensei_github.v6_pilot_runner.prepare_v6_fresh_analysis_context",
                    side_effect=AssertionError("unexpected fresh analysis"),
                ),
                patch(
                    "review_sensei_github.v6_workflow_event.v6_provider_settings",
                    side_effect=AssertionError("unexpected key selection"),
                ),
            ):
                rc, outcome = h._invoke_cli("issue_comment")
            self.assertEqual(rc, 0, outcome)
            self.assertEqual(outcome["model_calls_started"], 0)
            self.assertEqual(requests, [])
            self.assertEqual(outcome["approval_review_id"], h.pr.reviews[-1]["id"])
            case.assert_no_secret_outputs(h, outcome)

    def test_openrouter_reply_override_preserves_upstream_and_no_fallback(self):
        from tests.github import test_v6_operation_provider_routes as operations

        case = operations.InstalledOperationProviderRoutesTest()
        route = next(r for r in operations.ROUTES if r.backend == "openrouter")
        # The fixture checks the exact order, privacy policy, credential,
        # mandatory parameters and allow_fallbacks=False on the wire.
        with case.fixture(route, "issue_comment") as (h, requests):
            policy = h.tmp / ".reviewsensei.yml"
            policy.write_text(
                policy.read_text().replace(route.model, "deepseek/deepseek-v4.1-pro")
            )
            os.environ["SENSEI_STAGE_ROUTES"] = json.dumps(
                {"review": {"reply": {"model": route.model}}}
            )
            plan = case.plan(h, "issue_comment")
            os.environ["V6_EXPECTED_PLAN_SHA"] = plan["plan_sha"]
            rc, outcome = h._invoke_cli("issue_comment")
            self.assertEqual(rc, 0, outcome)
            self.assertEqual(requests, [route.endpoint])
            self.assertEqual(h.wire_efforts, [None])
            case.assert_no_secret_outputs(h, outcome)

    def test_pinned_custom_stage_is_registered_by_policy_before_any_effect(self):
        from tests.github import test_v6_operation_provider_routes as operations

        case = operations.InstalledOperationProviderRoutesTest()
        route = replace(
            next(r for r in operations.ROUTES if r.backend == "openai-compatible"),
            model="gpt-5.1",
        )
        # The operation fixture clears the environment. Windows locates git.exe
        # on the parent process PATH, even with a separate child environment.
        git = shutil.which("git")
        if git is None:
            self.fail("The pinned policy fixture requires Git")
        for change in ("none", "stage", "policy", "missing-plan"):
            with (
                self.subTest(change=change),
                case.fixture(route, "pull_request") as (h, requests),
                patch.dict(os.environ, {"PATH": str(Path(git).parent)}),
            ):
                policy = h.tmp / ".reviewsensei.yml"
                policy.write_text(
                    policy.read_text().replace(route.model, "primary-model")
                )
                stage = h.tmp / ".reviewsensei/stages/fixture.json"
                stage.parent.mkdir(parents=True)
                stage.write_text(
                    json.dumps(
                        {
                            "id": "fixture-review",
                            "name": "Fixture review",
                            "prompt_template": "{diff}",
                            "outputs": ["summary", "comments"],
                        }
                    )
                )
                shared = h.tmp / ".sensei.yml"
                shared.write_text(
                    _SHARED.replace("primary:", "primary-fixture-review:").replace(
                        "trusted-model", route.model
                    )
                )
                _policy_git(h.tmp, "init", "-q", "-b", "main")
                _policy_git(
                    h.tmp,
                    "add",
                    ".reviewsensei.yml",
                    ".sensei.yml",
                    ".reviewsensei/stages/fixture.json",
                )
                _policy_git(h.tmp, "commit", "-qm", "Trusted custom stage")
                os.environ["V6_EXPECTED_POLICY_COMMIT"] = _policy_git(
                    h.tmp, "rev-parse", "HEAD"
                )
                os.environ["SENSEI_STAGE_ROUTES"] = (
                    '{"review":{"primary-fixture-review":{"reasoning":"high"}}}'
                )
                plan = case.plan(h, "pull_request")
                if change != "missing-plan":
                    os.environ["V6_EXPECTED_PLAN_SHA"] = plan["plan_sha"]
                if change == "stage":
                    stage.write_text(
                        stage.read_text().replace("{diff}", "modified {diff}")
                    )
                if change == "policy":
                    shared.write_text(shared.read_text() + "# changed after planning\n")
                rc, outcome = h._invoke_cli("pull_request")
                if change == "none":
                    self.assertEqual(rc, 0, outcome)
                    self.assertEqual(requests, [route.endpoint])
                    self.assertEqual(h.wire_efforts, ["high"])
                else:
                    self.assertNotEqual(rc, 0, outcome)
                    self.assertEqual(requests, [])
                    self.assertEqual(h.store.calls, [])
                    self.assertEqual(
                        (h.pr.comments, h.pr.reviews, h.pr.review_comments),
                        ([], [], []),
                    )
                case.assert_no_secret_outputs(h, outcome)

    def test_reply_uses_planned_model_and_effort_and_rejects_drift(self):
        from tests.github import test_v6_operation_provider_routes as operations

        case = operations.InstalledOperationProviderRoutesTest()
        route = replace(
            next(r for r in operations.ROUTES if r.backend == "openai-compatible"),
            model="gpt-5.1",
        )
        for change in ("none", "shared", "variable"):
            with (
                self.subTest(change=change),
                case.fixture(route, "issue_comment") as (h, requests),
            ):
                policy = h.tmp / ".reviewsensei.yml"
                policy.write_text(
                    policy.read_text().replace(route.model, "primary-model")
                )
                shared = h.tmp / ".sensei.yml"
                shared.write_text(
                    _SHARED.replace("primary:", "reply:").replace(
                        "trusted-model", route.model
                    )
                )
                os.environ["SENSEI_REVIEW_REPLY_REASONING"] = "medium"
                plan = case.plan(h, "issue_comment")
                self.assertEqual(plan["credential"], route.credential)
                os.environ["V6_EXPECTED_PLAN_SHA"] = plan["plan_sha"]
                if change == "shared":
                    shared.write_text(
                        shared.read_text().replace(route.model, "gpt-6.2-sol")
                    )
                if change == "variable":
                    os.environ["SENSEI_REVIEW_REPLY_REASONING"] = "low"
                rc, outcome = h._invoke_cli("issue_comment")
                if change == "none":
                    self.assertEqual(rc, 0, outcome)
                    self.assertEqual(requests, [route.endpoint])
                    self.assertEqual(h.wire_efforts, ["medium"])
                else:
                    self.assertNotEqual(rc, 0)
                    self.assertIn("trusted inference plan changed", outcome["stderr"])
                    self.assertEqual(requests, [])
                    self.assertEqual(h.store.calls, [])
                    self.assertEqual(
                        (h.pr.comments, h.pr.reviews, h.pr.review_comments),
                        ([], [], []),
                    )
                case.assert_no_secret_outputs(h, outcome)
