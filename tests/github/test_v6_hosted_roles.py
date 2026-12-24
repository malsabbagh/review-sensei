"""Proposed role split. Only synthetic stage credentials and instrumented wires."""

import hashlib
import io
import json
import os
import socket
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from review_sensei_github import cli, v6_hosted_roles, v6_workflow_event
from review_sensei_github.v6_hosted_roles import (
    ISOLATED,
    REVIEW,
    SHARED,
    RoleSetupError,
    inspect_hosted_roles,
)

from review_sensei.configuration import MAX_CONFIG_BYTES, ConfigurationError
from review_sensei.decision_diagnostics import DecisionReason, DecisionUnavailable
from review_sensei.decision_execution import DecisionExecution
from review_sensei.models import ProviderRequest
from review_sensei.outcomes import ResourceBudget, ResourceBudgetTracker
from review_sensei.providers.decision import (
    OllamaCloudDecisionProvider,
    OpenRouterDecisionProvider,
)
from review_sensei.providers.ollama import OllamaProvider
from tests.core.test_review_decision_adapters import Wire, request_for, response_for

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures/hosted-roles"
MIXED = "88c3bc4ca438590ddf1c1679de3e09d73b0bf9cd32662757bae1d42adcda103c"
SENTINELS = {
    REVIEW.credential: "synthetic-ollama-only",
    ISOLATED.credential: "synthetic-openrouter-only",
}


def digest(root):
    return hashlib.sha256((root / ".reviewsensei.yml").read_bytes()).hexdigest()


class NoProviderSecrets(dict):
    def __getitem__(self, name):
        if name.endswith("_API_KEY"):
            raise AssertionError("secret read during planning")
        return super().__getitem__(name)

    def get(self, name, default=None):
        try:
            return self[name]
        except KeyError:
            return default


class HostedRoleTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("unexpected network"),
            )
        )
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.env = NoProviderSecrets(
            SENTINELS, GITHUB_OUTPUT=str(self.root / "outputs")
        )
        self.enterContext(patch.object(os, "environ", self.env))

    def command(self, root, fingerprint, *extra, workflow=False):
        args = [
            "check-hosted-routes",
            "--policy-root",
            str(root),
            "--policy-sha256",
            fingerprint,
            *extra,
        ]
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            if workflow:
                with self.assertRaises(SystemExit) as exit:
                    v6_workflow_event.main(args)
                code = exit.exception.code
            else:
                code = cli.main(args)
        for sentinel in (*SENTINELS.values(), "PRIVATE_INPUT", str(self.root)):
            self.assertNotIn(sentinel, stdout.getvalue() + stderr.getvalue())
        self.assertFalse((self.root / "outputs").exists())
        return code, stdout.getvalue(), stderr.getvalue()

    def test_cli_and_workflow_inspection_never_admit_mixed_origin(self):
        root = FIXTURES / "isolated"
        code, output, error = self.command(root, MIXED)
        self.assertEqual((code, error), (2, ""))
        self.assertEqual(
            self.command(root, MIXED, workflow=True), (code, output, error)
        )
        report = json.loads(output)
        self.assertEqual(report["status"], "held")
        self.assertEqual(report["diagnostic"], "v6_isolated_decision_unqualified")
        self.assertFalse(report["live_authorized"])
        self.assertEqual(report["authorized_effects"], [])
        self.assertEqual(set(report["roles"]), {"review", "decision"})
        identities = set()
        for role in (REVIEW, ISOLATED):
            row = report["roles"][role.role]
            self.assertEqual(row["model"], role.model)
            self.assertEqual(row["credential"], role.credential)
            self.assertEqual(row["identity"], "unknown")
            self.assertEqual(row["usage"]["calls"], 0)
            for field in ("selected_effort", "observed_effort", "observed_model"):
                self.assertIsNone(row[field])
            identities.add(row["configuration_sha256"])
        self.assertEqual(len(identities), 2)

    def test_reject_policy_drift_unsupported_bindings_and_caller_overrides(self):
        root = FIXTURES / "isolated"
        text = (root / ".reviewsensei.yml").read_text()
        self.assertEqual(
            self.command(root, "0" * 64), (2, "", "v6_role_policy_stale\n")
        )
        for policy in (
            text + "  api_key_env: OLLAMA_API_KEY\n",
            text + "  base_url: https://PRIVATE_INPUT.example/api/v1\n",
            text + "  base_url: https://openrouter.ai/api/v1\n",
            text.replace("cloud-ollama", "gemini"),
            text.replace("allow_remote: true", "allow_remote: false"),
            text.replace("enabled: true", "enabled: false"),
        ):
            (self.root / ".reviewsensei.yml").write_text(policy)
            code, out, error = self.command(self.root, digest(self.root))
            self.assertEqual((code, out), (2, ""))
            self.assertTrue(error.startswith("v6_"))
        for name in ("--endpoint", "--provider", "--model", "--github-output"):
            self.assertEqual(
                self.command(root, MIXED, name, "PRIVATE_INPUT")[:2], (2, "")
            )
        for key in ("REVIEWSENSEI_PROVIDER", "REVIEWSENSEI_MODEL"):
            with self.subTest(key=key), patch.dict(self.env, {key: "PRIVATE_INPUT"}):
                self.assertEqual(
                    dict(v6_workflow_event._planning_environment()),
                    {key: "PRIVATE_INPUT"},
                )
                for workflow in (False, True):
                    self.assertEqual(
                        self.command(root, MIXED, workflow=workflow),
                        (2, "", "v6_role_overrides_forbidden\n"),
                    )

    def test_matching_overrides_are_still_external_to_the_inspected_policy(self):
        root = FIXTURES / "isolated"
        for name, value in (
            ("REVIEWSENSEI_PROVIDER", "cloud-ollama"),
            ("REVIEWSENSEI_MODEL", REVIEW.model),
        ):
            with self.subTest(name=name), patch.dict(self.env, {name: value}):
                for workflow in (False, True):
                    self.assertEqual(
                        self.command(root, MIXED, workflow=workflow),
                        (2, "", "v6_role_overrides_forbidden\n"),
                    )

    def test_unavailable_and_invalid_policy_fail_with_fixed_diagnostics(self):
        path = self.root / ".reviewsensei.yml"
        unavailable = (2, "", "v6_role_policy_unavailable\n")
        self.assertEqual(self.command(self.root, MIXED), unavailable)
        path.mkdir()
        self.assertEqual(self.command(self.root, MIXED), unavailable)
        self.assertEqual(self.command(path / "missing", MIXED), unavailable)
        path.rmdir()
        for data in (b"PRIVATE_INPUT\xff", b"x" * (MAX_CONFIG_BYTES + 1)):
            path.write_bytes(data)
            self.assertEqual(
                self.command(self.root, digest(self.root)),
                (2, "", "v6_role_policy_invalid\n"),
            )

    def test_linked_policy_components_are_refused_even_with_matching_bytes(self):
        parent = self.root / "real"
        root = parent / "policy"
        root.mkdir(parents=True)
        source = FIXTURES / "isolated/.reviewsensei.yml"
        (root / source.name).write_bytes(source.read_bytes())
        linked_parent = self.root / "linked-parent"
        linked_root = self.root / "linked-root"
        try:
            linked_parent.symlink_to(parent, target_is_directory=True)
            linked_root.symlink_to(root, target_is_directory=True)
            (self.root / source.name).symlink_to(source)
        except (OSError, NotImplementedError):
            self.skipTest("creating symlinks is unavailable")
        for target in (linked_parent / "policy", linked_root, self.root):
            for openat in {False, v6_hosted_roles._POLICY_OPENAT}:
                with (
                    self.subTest(target=target.name, openat=openat),
                    patch.object(v6_hosted_roles, "_POLICY_OPENAT", openat),
                ):
                    self.assertEqual(
                        self.command(target, MIXED, workflow=True),
                        (2, "", "v6_role_policy_unavailable\n"),
                    )

    def test_portable_policy_rejects_links_without_symlink_privileges(self):
        policy = self.root / ".reviewsensei.yml"
        policy.write_bytes((FIXTURES / "isolated/.reviewsensei.yml").read_bytes())
        original_lstat = Path.lstat

        for component in (self.root.parent, self.root, policy):
            for kind in ("reparse", "symlink"):
                with self.subTest(component=component.name, kind=kind):
                    info = SimpleNamespace(
                        st_mode=stat.S_IFLNK
                        if kind == "symlink"
                        else component.stat().st_mode,
                        st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT
                        if kind == "reparse"
                        else 0,
                    )

                    def lstat(path, target=component, result=info):
                        return result if path == target else original_lstat(path)

                    with (
                        patch.object(v6_hosted_roles, "_POLICY_OPENAT", False),
                        patch.object(Path, "lstat", lstat),
                        patch.object(os, "open") as opened,
                    ):
                        self.assertEqual(
                            self.command(self.root, MIXED),
                            (2, "", "v6_role_policy_unavailable\n"),
                        )
                        opened.assert_not_called()

    def test_policy_file_replaced_before_open_is_never_parsed(self):
        policy = self.root / ".reviewsensei.yml"
        replacement = self.root / "replacement"
        data = (FIXTURES / "isolated/.reviewsensei.yml").read_bytes()
        original_open = os.open

        def swap_before_open(target, *args, **kwargs):
            if Path(target).name == policy.name:
                replacement.replace(policy)
            return original_open(target, *args, **kwargs)

        for openat in {False, v6_hosted_roles._POLICY_OPENAT}:
            with (
                self.subTest(openat=openat),
                patch.object(v6_hosted_roles, "_POLICY_OPENAT", openat),
            ):
                policy.write_bytes(data)
                replacement.write_bytes(data)
                self.assertEqual(
                    inspect_hosted_roles(self.root, MIXED).roles, (REVIEW, ISOLATED)
                )
                with (
                    patch.object(os, "open", side_effect=swap_before_open),
                    patch.object(v6_hosted_roles, "parse_configuration_text") as parse,
                ):
                    self.assertEqual(
                        self.command(self.root, MIXED),
                        (2, "", "v6_role_policy_unavailable\n"),
                    )
                    parse.assert_not_called()
                self.assertFalse(replacement.exists())

    def test_decision_mismatches_share_the_closed_matrix_diagnostic(self):
        original = (FIXTURES / "isolated/.reviewsensei.yml").read_text()
        for old, new in (
            ("typesafe/jev-1.13", "other/model"),
            ("typesafe\n", "other\n"),
        ):
            (self.root / ".reviewsensei.yml").write_text(original.replace(old, new))
            with self.subTest(old=old):
                self.assertEqual(
                    self.command(self.root, digest(self.root)),
                    (2, "", "v6_decision_route_unqualified\n"),
                )

    def test_real_workflow_entry_still_refuses_split_and_rolls_back_cleanly(self):
        event_path = self.root / "pull-request.json"
        event_path.write_text(json.dumps({"action": "opened", "number": 2}))
        self.env.update(
            EVENT_KIND="pull_request",
            GITHUB_EVENT_PATH=str(event_path),
            REPOSITORY="org/repo",
            REPOSITORY_ID="1",
            PULL_REQUEST="2",
            HEAD_SHA="a" * 40,
            GITHUB_API_URL="https://api.github.com",
            GITHUB_TOKEN="fixture-token",
        )
        event = SimpleNamespace(operation="review", head_sha=self.env["HEAD_SHA"])
        self.enterContext(
            patch.object(v6_workflow_event, "read_workflow_event", return_value=event)
        )
        self.env["POLICY_ROOT"] = str(FIXTURES / "isolated")
        with self.assertRaisesRegex(ConfigurationError, "same provider's HTTPS origin"):
            v6_workflow_event.main()
        path = self.root / "outputs"
        self.assertFalse(path.exists())
        for name, enabled in (("shared", True), ("disabled", False)):
            root = FIXTURES / name
            self.env["POLICY_ROOT"] = str(root)
            code, output, error = self.command(root, digest(root))
            self.assertEqual((code, error), (0, ""))
            self.assertEqual(json.loads(output)["decision_enabled"], enabled)
            v6_workflow_event.main()
            data = path.read_text()
            self.assertIn("credential=OLLAMA_API_KEY\n", data)
            self.assertNotIn("OPENROUTER_API_KEY", data)
            self.assertNotIn("synthetic-", data)
            path.unlink()

    def test_stage_assignments_fail_closed_as_a_set_before_any_wire(self):
        plan = inspect_hosted_roles(FIXTURES / "isolated", MIXED)
        review, decision = (plan.reference(role) for role in plan.roles)
        valid = {"review": review, "decision": decision}
        for invalid in (
            {"review": review},
            {"decision": decision},
            {"decision": review, "review": decision},
            valid | {"decision": replace(decision, credential=review.credential)},
            valid | {"decision": replace(decision, origin=review.origin)},
            valid | {"decision": replace(decision, policy_sha256="a" * 64)},
            valid
            | {
                "review": replace(
                    review, configuration_sha256=decision.configuration_sha256
                )
            },
            valid | {"code": review},
            valid | {"publisher": decision},
        ):
            with self.assertRaises(RoleSetupError):
                plan.check_assignments(
                    invalid,
                    current_policy_sha256=MIXED,
                    available_names=frozenset(SENTINELS),
                )
        for missing in plan.roles:
            with self.assertRaisesRegex(
                RoleSetupError, f"v6_{missing.role}_credential_unavailable"
            ):
                plan.check_assignments(
                    valid,
                    current_policy_sha256=MIXED,
                    available_names=frozenset(SENTINELS) - {missing.credential},
                )
        with self.assertRaisesRegex(RoleSetupError, "policy_stale"):
            plan.check_assignments(
                valid,
                current_policy_sha256="f" * 64,
                available_names=frozenset(SENTINELS),
            )
        with self.assertRaisesRegex(RoleSetupError, "not_planned"):
            plan.reference(SHARED)

    def test_foreign_assignment_precedes_missing_wrong_or_unavailable_role(self):
        for name in ("disabled", "shared", "isolated"):
            root = FIXTURES / name
            plan = inspect_hosted_roles(root, digest(root))
            valid = {role.role: plan.reference(role) for role in plan.roles}
            review = valid["review"]
            wrong = replace(review, configuration_sha256="a" * 64)
            replaced = valid.copy()
            replaced["code"] = replaced.pop("review")
            for entries in (
                valid | {"code": review},
                valid | {"review": wrong, "code": review},
                replaced,
            ):
                with self.subTest(name=name, keys=tuple(entries)):
                    with self.assertRaisesRegex(
                        RoleSetupError, "^v6_unexpected_role_binding$"
                    ):
                        plan.check_assignments(
                            entries,
                            current_policy_sha256=plan.policy_sha256,
                            available_names=frozenset(),
                        )
            with self.assertRaisesRegex(
                RoleSetupError, "^v6_review_credential_binding_required$"
            ):
                plan.check_assignments(
                    {},
                    current_policy_sha256=plan.policy_sha256,
                    available_names=frozenset(),
                )

    def test_standalone_adapter_cannot_expand_the_hosted_matrix(self):
        text = (FIXTURES / "isolated/.reviewsensei.yml").read_text()
        for profile, model in (
            ("openai-compatible", "gpt-6-luna"),
            ("gemini", "gemini-3.8-flash"),
        ):
            candidate = (
                text.replace("openrouter", profile)
                .replace("typesafe/jev-1.13", model)
                .replace("  upstream_provider: typesafe\n", "")
            )
            (self.root / ".reviewsensei.yml").write_text(candidate)
            with self.subTest(profile=profile):
                self.assertEqual(
                    self.command(self.root, digest(self.root)),
                    (2, "", "v6_decision_route_unqualified\n"),
                )

    def test_real_adapters_send_only_the_bound_key_and_role_payload(self):
        for name in ("isolated", "shared", "disabled"):
            with self.subTest(name=name):
                self.exercise_wires(FIXTURES / name)

    def test_decision_timeout_keeps_its_reservation_without_review_fallback(self):
        for name, role, adapter in (
            ("isolated", ISOLATED, OpenRouterDecisionProvider),
            ("shared", SHARED, OllamaCloudDecisionProvider),
        ):
            with self.subTest(name=name):
                self.exercise_timeout(FIXTURES / name, role, adapter)

    def exercise_timeout(self, root, role, adapter):
        policy = (root / ".reviewsensei.yml").read_text()
        (self.root / ".reviewsensei.yml").write_text(policy + "  max_calls: 1\n")
        plan = inspect_hosted_roles(self.root, digest(self.root))
        original = inspect_hosted_roles(root, digest(root))
        self.assertNotEqual(plan.reference(role), original.reference(role))
        tracker = ResourceBudgetTracker(ResourceBudget())
        tracker.count_decision_api_against_call_limit = False
        execution = DecisionExecution(tracker, plan.decision, total_call_limit=1)
        wire = Wire(error=TimeoutError("PRIVATE_INPUT"))
        provider = adapter(plan.decision, key=SENTINELS[role.credential], opener=wire)
        reserved = execution.remaining_response_bytes()
        self.assertGreater(reserved, 0)
        for reason in (DecisionReason.TRANSPORT_TIMEOUT, DecisionReason.BUDGET):
            with self.assertRaises(DecisionUnavailable) as exc:
                provider.evaluate(request_for(plan.decision), execution)
            self.assertEqual(exc.exception.reason, reason)
            self.assertNotIn("PRIVATE_INPUT", str(exc.exception))
            self.assertEqual(
                (
                    execution.calls,
                    tracker.decision_api_calls,
                    tracker.metered_provider_calls,
                ),
                (1, 1, 0),
            )
            self.assertEqual(tracker.response_bytes_reserved, reserved)
        self.assert_wire(wire, role)

    def exercise_wires(self, root):
        plan = inspect_hosted_roles(root, digest(root))
        assignments = {role.role: plan.reference(role) for role in plan.roles}
        plan.check_assignments(
            assignments,
            current_policy_sha256=digest(root),
            available_names=frozenset(SENTINELS),
        )
        request = ProviderRequest(prompt="private-review-fixture", max_output_tokens=64)
        review_wire = Wire(
            {
                "model": REVIEW.model,
                "response": "{}",
                "done": True,
                "done_reason": "stop",
                "eval_count": 2,
            }
        )
        review = OllamaProvider(
            base_url=REVIEW.origin + "/api",
            model=REVIEW.model,
            api_key=SENTINELS[assignments["review"].credential],
            allow_model_override=False,
            require_completion_metadata=True,
            opener=lambda req, *, timeout, context: review_wire(req, timeout=timeout),
        )
        self.assertEqual(review.complete(request).model, REVIEW.model)
        self.assertEqual(
            self.assert_wire(review_wire, REVIEW)["prompt"], request.prompt
        )
        if not plan.decision.enabled:
            self.assertEqual(set(assignments), {"review"})
            return

        role = plan.roles[1]
        config = plan.decision
        reply = response_for(config)
        provider = OpenRouterDecisionProvider
        if role == SHARED:
            reply["model"] = role.model
            provider = OllamaCloudDecisionProvider
        wire = Wire(reply)
        adapter = provider(
            config, key=SENTINELS[assignments["decision"].credential], opener=wire
        )
        tracker = ResourceBudgetTracker(ResourceBudget())
        tracker.count_decision_api_against_call_limit = False
        execution = DecisionExecution(tracker, config, total_call_limit=1)
        answer = adapter.evaluate(request_for(config), execution)
        self.assertEqual(
            (
                execution.calls,
                tracker.decision_api_calls,
                tracker.metered_provider_calls,
            ),
            (1, 1, 0),
        )
        self.assertEqual(
            (answer.requested_model, answer.actual_model), (role.model, reply["model"])
        )
        self.assertEqual((answer.input_tokens, answer.output_tokens), (23, 7))
        payload = self.assert_wire(wire, role)
        self.assertEqual(set(payload["questions"]), {"concern"})
        self.assertEqual(payload["state"]["candidate_id"], "c1")
        self.assertNotIn(request.prompt, json.dumps(payload))
        if role == ISOLATED:
            self.assertEqual(
                payload["provider"],
                {
                    "order": ["typesafe"],
                    "allow_fallbacks": False,
                    "require_parameters": True,
                    "data_collection": "deny",
                    "zdr": True,
                },
            )
        else:
            self.assertNotIn("provider", payload)

    def assert_wire(self, wire, route):
        self.assertEqual(len(wire.requests), 1)
        request, _ = wire.requests[0]
        self.assertEqual(
            (request.method, request.full_url), ("POST", route.origin + route.path)
        )
        self.assertEqual(
            request.get_header("Authorization"), "Bearer " + SENTINELS[route.credential]
        )
        for value in SENTINELS.values():
            self.assertNotIn(value.encode(), request.data)
        payload = json.loads(request.data)
        self.assertEqual(payload["model"], route.model)
        return payload
