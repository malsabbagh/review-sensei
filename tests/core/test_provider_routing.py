from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest

from review_sensei.errors import ProviderError, ReviewInputError
from review_sensei.providers.profiles import ProviderProfile, get_provider_profile
from review_sensei.providers.registry import ProviderSettings, default_registry
from review_sensei.providers.routing import (
    bind_stage_providers,
    resolve_stage_profile_name,
)
from review_sensei.stage_limits import StageLimits
from review_sensei.stages import Stage


def _stage(name: str, *, profile: str | None = None) -> Stage:
    return Stage(
        name=name,
        prompt_template="{diff}",
        outputs=("summary",),
        provider_profile=profile,
    )


class ProviderRoutingTests(unittest.TestCase):
    def test_stage_inherits_run_profile_when_omitted(self) -> None:
        self.assertEqual(
            resolve_stage_profile_name(run_profile="local-private", stage_profile=None),
            "local-private",
        )

    def test_unprofiled_run_cannot_select_remote_stage_profile(self) -> None:
        with self.assertRaisesRegex(ProviderError, "cannot select a remote"):
            resolve_stage_profile_name(run_profile=None, stage_profile="fast-triage")

    def test_unprofiled_run_cannot_pin_local_stage_profile(self) -> None:
        with self.assertRaisesRegex(ProviderError, "cannot pin a stage"):
            resolve_stage_profile_name(run_profile=None, stage_profile="local-private")
        with self.assertRaisesRegex(ProviderError, "cannot pin a stage"):
            bind_stage_providers(
                registry=default_registry(),
                settings=ProviderSettings(name="ollama", model="qwen3.5:4b"),
                stages=[_stage("Summary", profile="local-private")],
            )

    def test_local_profile_cannot_fall_back_to_remote_stage(self) -> None:
        with self.assertRaisesRegex(ProviderError, "cannot fall back to a remote"):
            resolve_stage_profile_name(
                run_profile="local-private", stage_profile="fast-triage"
            )

    def test_stage_fixture_profile_rejects_with_fixture_error(self) -> None:
        with self.assertRaisesRegex(
            ProviderError, "fixture provider cannot be combined"
        ):
            resolve_stage_profile_name(
                run_profile="fast-triage", stage_profile="fixture"
            )

    def test_remote_run_may_narrow_to_local_private(self) -> None:
        self.assertEqual(
            resolve_stage_profile_name(
                run_profile="fast-triage", stage_profile="local-private"
            ),
            "local-private",
        )

    def test_stage_cannot_switch_remote_adapters(self) -> None:
        with self.assertRaisesRegex(ProviderError, "cannot switch providers"):
            resolve_stage_profile_name(
                run_profile="fast-triage", stage_profile="deep-verification"
            )

    def test_stage_aliases_resolve_like_run_profile(self) -> None:
        with self.assertRaisesRegex(ProviderError, "cannot pin a stage"):
            resolve_stage_profile_name(run_profile=None, stage_profile="local")
        self.assertEqual(
            resolve_stage_profile_name(
                run_profile="fast-triage", stage_profile="local/private"
            ),
            "local-private",
        )

    def test_bind_reuses_run_provider_when_stage_matches(self) -> None:
        stages = [_stage("Default Review Stage")]
        provider, mapping = bind_stage_providers(
            registry=default_registry(),
            settings=ProviderSettings.for_profile("local-private", model="qwen3.5:4b"),
            stages=stages,
        )
        self.assertEqual(provider.name, "ollama")
        self.assertEqual(dict(mapping), {})

    def test_bind_reuses_run_provider_when_run_profile_uses_alias(self) -> None:
        stages = [_stage("Default Review Stage")]
        provider, mapping = bind_stage_providers(
            registry=default_registry(),
            settings=ProviderSettings.for_profile("local", model="qwen3.5:4b"),
            stages=stages,
        )
        self.assertEqual(provider.name, "ollama")
        self.assertEqual(dict(mapping), {})

    def test_alias_stage_profile_does_not_rebuild_matching_provider(self) -> None:
        stages = [_stage("Summary", profile="local")]
        provider, mapping = bind_stage_providers(
            registry=default_registry(),
            settings=ProviderSettings.for_profile("local", model="qwen3.5:4b"),
            stages=stages,
        )
        self.assertEqual(provider.name, "ollama")
        self.assertEqual(dict(mapping), {})

    def test_same_profile_stage_model_reapplies_profile_credential_policy(self) -> None:
        profile = replace(
            get_provider_profile("fast-triage"),
            stage_models=(("Comments", "gpt-4o"),),
        )
        stages = [_stage("Comments", profile="fast-triage")]

        def profile_lookup(name: str) -> ProviderProfile:
            selected = get_provider_profile(name)
            if selected.name == "fast-triage":
                return profile
            return selected

        with (
            patch(
                "review_sensei.providers.profiles.get_provider_profile",
                side_effect=profile_lookup,
            ),
            patch(
                "review_sensei.providers.routing.get_provider_profile",
                side_effect=profile_lookup,
            ),
            patch(
                "review_sensei.providers.registry.get_provider_profile",
                side_effect=profile_lookup,
            ),
        ):
            _, mapping = bind_stage_providers(
                registry=default_registry(),
                settings=ProviderSettings.for_profile(
                    "fast-triage", model="gpt-4o-mini", api_key="secret"
                ),
                stages=stages,
                stage_models={"Comments": "gpt-4o"},
            )
        stage_provider = mapping["Comments"]
        self.assertEqual(stage_provider.model, "gpt-4o")
        self.assertEqual(getattr(stage_provider, "api_key", None), "secret")

    def test_bind_does_not_forward_remote_credential_when_narrowing(self) -> None:
        stages = [_stage("Summary", profile="local-private")]
        provider, mapping = bind_stage_providers(
            registry=default_registry(),
            settings=ProviderSettings.for_profile(
                "fast-triage", model="gpt-4o-mini", api_key="secret"
            ),
            stages=stages,
            stage_models={"Summary": "qwen3.5:4b"},
        )
        self.assertEqual(provider.name, "openai-compatible")
        self.assertEqual(getattr(provider, "api_key", None), "secret")
        local = mapping["Summary"]
        self.assertEqual(local.name, "ollama")
        self.assertIsNot(local, provider)
        self.assertIsNone(getattr(local, "api_key", None))
        self.assertTrue(local.base_url.startswith("http://127.0.0.1"))

    def test_fixture_run_rejects_stage_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "ok.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ProviderError, "fixture"):
                bind_stage_providers(
                    registry=default_registry(),
                    settings=ProviderSettings(name="fixture", fixture_response=path),
                    stages=[_stage("Summary", profile="local-private")],
                )

    def test_fixture_response_run_rejects_stage_profiles_without_fixture_name(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "ok.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ProviderError, "fixture"):
                bind_stage_providers(
                    registry=default_registry(),
                    settings=ProviderSettings(
                        model="qwen3.5:4b",
                        name="ollama",
                        fixture_response=path,
                    ),
                    stages=[_stage("Summary", profile="local-private")],
                )

    def test_model_for_stage_rejects_empty_stage_name(self) -> None:
        profile = get_provider_profile("fast-triage")
        with self.assertRaisesRegex(
            ValueError, "stage name must be a non-empty string"
        ):
            profile.model_for_stage("")

    def test_registry_rejects_run_level_stage_model_without_routing_flag(self) -> None:
        profile = replace(
            get_provider_profile("fast-triage"),
            stage_models=(("Comments", "gpt-4o"),),
        )
        with patch(
            "review_sensei.providers.registry.get_provider_profile",
            return_value=profile,
        ):
            with self.assertRaisesRegex(ProviderError, "stage routing"):
                default_registry().create(
                    ProviderSettings(
                        name="openai-compatible",
                        profile="fast-triage",
                        model="gpt-4o",
                        api_key="secret",
                    )
                )

    def test_bind_selects_declared_per_stage_model_without_endpoint_change(
        self,
    ) -> None:
        profile = replace(
            get_provider_profile("fast-triage"),
            stage_models=(("Comments", "gpt-4o"),),
        )
        stages = [_stage("Comments"), _stage("Summary")]

        def profile_lookup(name: str) -> ProviderProfile:
            selected = get_provider_profile(name)
            if selected.name == "fast-triage":
                return profile
            return selected

        with (
            patch(
                "review_sensei.providers.profiles.get_provider_profile",
                side_effect=profile_lookup,
            ),
            patch(
                "review_sensei.providers.routing.get_provider_profile",
                side_effect=profile_lookup,
            ),
            patch(
                "review_sensei.providers.registry.get_provider_profile",
                side_effect=profile_lookup,
            ),
        ):
            run_provider, mapping = bind_stage_providers(
                registry=default_registry(),
                settings=ProviderSettings.for_profile(
                    "fast-triage", model="gpt-4o-mini", api_key="secret"
                ),
                stages=stages,
                stage_models={"Comments": "gpt-4o"},
            )
        self.assertEqual(run_provider.model, "gpt-4o-mini")
        self.assertEqual(run_provider.base_url, "https://api.openai.com/v1")
        self.assertEqual(mapping["Comments"].model, "gpt-4o")
        self.assertNotIn("Summary", mapping)

    def test_profile_rejects_undeclared_stage_model(self) -> None:
        with self.assertRaisesRegex(ProviderError, "model cannot be overridden"):
            default_registry().create(
                ProviderSettings(
                    name="openai-compatible",
                    profile="fast-triage",
                    model="attacker-model",
                    api_key="secret",
                )
            )

    def test_custom_profile_stage_models_must_be_unique(self) -> None:
        with self.assertRaisesRegex(ValueError, "unique"):
            ProviderProfile(
                name="broken",
                provider="ollama",
                model="qwen3.5:4b",
                base_url="http://127.0.0.1:11434/api",
                endpoint_scope="local",
                timeout_seconds=1,
                max_output_tokens=1,
                stage_models=(("Summary", "one"), ("Summary", "two")),
            )

    def test_profiles_declare_json_output_and_no_fallback(self) -> None:
        for name in ("local-private", "fast-triage", "deep-verification"):
            profile = get_provider_profile(name)
            self.assertEqual(profile.structured_output, "json_object")
            self.assertEqual(profile.permitted_fallback, "none")

    def test_installed_workflows_do_not_pass_profile_or_hard_code_provider_details(
        self,
    ) -> None:
        root = Path(__file__).resolve().parents[2]
        workflow_path = root / ".github" / "workflows" / "review-sensei-run.yml"
        example_path = root / "examples" / "github-actions" / "review-sensei-review.yml"
        if not workflow_path.is_file() or not example_path.is_file():
            self.skipTest(
                "workflow fixtures are only available in a repository checkout"
            )
        workflow = workflow_path.read_text(encoding="utf-8")
        example = example_path.read_text(encoding="utf-8")
        for text in (workflow, example):
            self.assertNotIn("--profile", text)
            self.assertNotIn("api.openai.com", text)
            self.assertNotIn("openrouter.ai", text)
        # Backend, endpoint, and model are always plan outputs of the trusted
        # configuration: the runner holds no provider default and no model chain.
        self.assertIn(
            'review_args+=(--provider "$BACKEND" --base-url "$BASE_URL"'
            ' --model "$MODEL")',
            workflow,
        )
        # Each credential is an optional declared secret, referenced only
        # through the secrets context: nothing is embedded, and the runner
        # rejects any credential reference outside the declared set.
        for name in ("OLLAMA_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY"):
            with self.subTest(secret=name):
                self.assertIn(f"      {name}:\n        required: false\n", workflow)
                self.assertIn(f"{name}: ${{{{ secrets.{name} }}}}", workflow)
        self.assertIn("OLLAMA_API_KEY|OPENROUTER_API_KEY|OPENAI_API_KEY", workflow)


class StageProviderProfileTests(unittest.TestCase):
    def test_stage_json_accepts_canonical_profile(self) -> None:
        stage = Stage.from_dict(
            {
                "name": "Summary",
                "prompt_template": "{diff}",
                "outputs": ["summary"],
                "provider_profile": "local-private",
            }
        )
        self.assertEqual(stage.provider_profile, "local-private")

    def test_stage_json_accepts_profile_alias_and_rejects_unknown_name(self) -> None:
        stage = Stage.from_dict(
            {
                "name": "Summary",
                "prompt_template": "{diff}",
                "outputs": ["summary"],
                "provider_profile": "local",
            }
        )
        self.assertEqual(stage.provider_profile, "local-private")
        with self.assertRaises(ReviewInputError) as raised:
            Stage.from_dict(
                {
                    "name": "Summary",
                    "prompt_template": "{diff}",
                    "outputs": ["summary"],
                    "provider_profile": "not-a-profile",
                }
            )
        self.assertEqual(str(raised.exception), "stage provider_profile is unknown")
        self.assertNotIn("not-a-profile", str(raised.exception))


if __name__ == "__main__":
    unittest.main()


def test_run_revision_is_not_an_independent_named_stage_grant():
    from review_sensei.decision_configuration import DEEPSEEK_CLOUD_PIN

    stage = Stage(
        "synthetic-stage",
        "Review {diff}",
        ("summary", "comments"),
        provider_profile="deep-verification",
    )
    settings = ProviderSettings.for_profile(
        "deep-verification", model="deepseek-v4.1-flash:cloud", api_key="fixture"
    )
    with pytest.raises(ProviderError, match="not qualified for the named stage"):
        bind_stage_providers(
            registry=default_registry(),
            settings=settings,
            stages=[stage],
            stage_models={stage.name: DEEPSEEK_CLOUD_PIN},
        )
    # The already-admitted pin can be inherited. A separate per-stage call
    # allowance creates an adapter without changing the immutable profile cap.
    settings = ProviderSettings.for_profile(
        "deep-verification", model=DEEPSEEK_CLOUD_PIN, api_key="fixture"
    )
    provider, mapping = bind_stage_providers(
        registry=default_registry(),
        settings=settings,
        stages=[stage],
        stage_models={stage.name: DEEPSEEK_CLOUD_PIN},
    )
    assert provider.model == DEEPSEEK_CLOUD_PIN
    assert not mapping
    _, scoped = bind_stage_providers(
        registry=default_registry(),
        settings=settings,
        stages=[stage],
        stage_models={stage.name: DEEPSEEK_CLOUD_PIN},
        stage_limits={stage.name: StageLimits(max_calls=1, scope="synthetic")},
    )
    assert scoped[stage.name].model == DEEPSEEK_CLOUD_PIN
    assert scoped[stage.name].stage_limits.max_calls == 1
    assert scoped[stage.name].timeout_seconds == 900
