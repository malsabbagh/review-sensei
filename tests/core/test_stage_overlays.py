"""Unit, CLI, doctor, and hosted v6 qualification for additive stage overlays (#877)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from review_sensei.configuration import (
    ConfigurationError,
    customization_directories,
    default_configuration,
    load_configuration,
)
from review_sensei.diagnostics import run_doctor
from review_sensei.errors import ReviewInputError
from review_sensei.models import transaction_stage_identity
from review_sensei.service import DEFAULT_CATEGORY_CATALOG, DEFAULT_STAGES
from review_sensei.stages import (
    StageOverlay,
    apply_stage_overlays,
    load_stage_overlays_from_dir,
    load_stages_with_overlays,
)


def _write_json(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


class StageOverlaysTests(unittest.TestCase):
    def test_unconfigured_defaults_are_byte_for_byte_unchanged(self) -> None:
        self.assertIsNone(
            load_stages_with_overlays(
                stages_dir=None, stage_overlays_dir=None, categories_dir=None
            )
        )
        self.assertEqual(DEFAULT_STAGES[0].id, None)
        self.assertEqual(DEFAULT_STAGES[0].stable_id, "default-review")
        stage_id_entry, _ = transaction_stage_identity(DEFAULT_STAGES)
        self.assertEqual(
            set(stage_id_entry[0].keys()),
            {"name", "outputs", "categories", "provider_profile"},
        )

    def test_override_and_insert_before_after_preserve_order_and_provenance(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            overlays_dir = Path(tmp) / "stage-overlays"
            _write_json(
                overlays_dir / "01-override-default.json",
                {
                    "schema": "sensei.review.stage-overlay/1.0",
                    "id": "default-override",
                    "action": "override",
                    "target": "default-review",
                    "prompt_template": (
                        "Updated review prompt:\n{review_categories}\n{review_context}\n{diff}\n"
                    ),
                },
            )
            _write_json(
                overlays_dir / "02-before.json",
                {
                    "schema": "sensei.review.stage-overlay/1.0",
                    "id": "pre-check",
                    "action": "insert",
                    "target": "default-review",
                    "position": "before",
                    "name": "Pre-Check Stage",
                    "category_ids": ["correctness"],
                    "outputs": ["comments"],
                    "prompt_template": "Pre-check:\n{review_categories}\n{review_context}\n{diff}\n",
                },
            )
            _write_json(
                overlays_dir / "03-after.json",
                {
                    "schema": "sensei.review.stage-overlay/1.0",
                    "id": "security-pass",
                    "action": "insert",
                    "target": "default-review",
                    "position": "after",
                    "name": "Security Deep Pass",
                    "category_ids": ["security"],
                    "outputs": ["comments"],
                    "prompt_template": "Security pass:\n{review_categories}\n{review_context}\n{diff}\n",
                },
            )

            loaded = load_stages_with_overlays(
                stages_dir=None, stage_overlays_dir=overlays_dir, categories_dir=None
            )
            assert loaded is not None
            self.assertEqual(
                [s.stable_id for s in loaded],
                ["pre-check", "default-review", "security-pass"],
            )
            self.assertIn("Updated review prompt:", loaded[1].prompt_template)

            # Overridden/inserted stages always emit id and prompt_sha256 provenance.
            identity, _ = transaction_stage_identity(loaded)
            for item in identity:
                self.assertIn("id", item)
                self.assertIn("prompt_sha256", item)

            # Replay produces identical stage list and identity.
            loaded_again = load_stages_with_overlays(
                stages_dir=None, stage_overlays_dir=overlays_dir, categories_dir=None
            )
            assert loaded_again is not None
            self.assertEqual(loaded, loaded_again)
            identity_again, _ = transaction_stage_identity(loaded_again)
            self.assertEqual(identity, identity_again)

    def test_custom_categories_merge_with_packaged_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            categories_dir = root / "categories"
            overlays_dir = root / "stage-overlays"
            _write_json(
                categories_dir / "perf.json",
                {
                    "id": "performance",
                    "title": "Performance",
                    "focus": ["Check for O(n^2) loops in hot paths."],
                },
            )
            _write_json(
                overlays_dir / "01-perf.json",
                {
                    "schema": "sensei.review.stage-overlay/1.0",
                    "id": "perf-stage",
                    "action": "insert",
                    "target": "default-review",
                    "position": "after",
                    "name": "Performance Pass",
                    "category_ids": ["security", "performance"],
                    "outputs": ["comments"],
                    "prompt_template": "Check:\n{review_categories}\n{review_context}\n{diff}\n",
                },
            )
            stages = load_stages_with_overlays(
                stages_dir=None,
                stage_overlays_dir=overlays_dir,
                categories_dir=categories_dir,
            )
            assert stages is not None
            self.assertEqual(
                [c.id for c in stages[1].categories], ["security", "performance"]
            )

    def test_fail_closed_validation_rejects_invalid_overlays(self) -> None:
        # Unknown target
        with self.assertRaisesRegex(ReviewInputError, "unknown target"):
            apply_stage_overlays(
                DEFAULT_STAGES,
                [
                    StageOverlay(
                        id="x",
                        action="override",
                        target="no-such-stage",
                        name="X",
                    )
                ],
                category_catalog=DEFAULT_CATEGORY_CATALOG,
            )
        # Duplicate overlay ID
        with self.assertRaisesRegex(ReviewInputError, "duplicate stage overlay id"):
            apply_stage_overlays(
                DEFAULT_STAGES,
                [
                    StageOverlay(
                        id="dup",
                        action="insert",
                        target="default-review",
                        position="after",
                        name="Dup 1",
                        prompt_template="{diff}",
                        outputs=("comments",),
                    ),
                    StageOverlay(
                        id="dup",
                        action="insert",
                        target="default-review",
                        position="after",
                        name="Dup 2",
                        prompt_template="{diff}",
                        outputs=("comments",),
                    ),
                ],
                category_catalog=DEFAULT_CATEGORY_CATALOG,
            )
        # Duplicate override targeting same stage
        with self.assertRaisesRegex(ReviewInputError, "duplicate override overlay"):
            apply_stage_overlays(
                DEFAULT_STAGES,
                [
                    StageOverlay(
                        id="o1",
                        action="override",
                        target="default-review",
                        prompt_template="{review_categories}\n{review_context}\n{diff}",
                    ),
                    StageOverlay(
                        id="o2",
                        action="override",
                        target="default-review",
                        prompt_template="{review_categories}\n{review_context}\n{diff}",
                    ),
                ],
                category_catalog=DEFAULT_CATEGORY_CATALOG,
            )
        # Insert ID collision with existing stage ID
        with self.assertRaisesRegex(ReviewInputError, "collides with an existing"):
            apply_stage_overlays(
                DEFAULT_STAGES,
                [
                    StageOverlay(
                        id="default-review",
                        action="insert",
                        target="default-review",
                        position="after",
                        name="Collider",
                        prompt_template="{diff}",
                        outputs=("comments",),
                    )
                ],
                category_catalog=DEFAULT_CATEGORY_CATALOG,
            )
        # Unknown category_id
        with self.assertRaisesRegex(ReviewInputError, "unknown review category"):
            apply_stage_overlays(
                DEFAULT_STAGES,
                [
                    StageOverlay(
                        id="missing-cat",
                        action="insert",
                        target="default-review",
                        position="after",
                        name="Missing Cat",
                        category_ids=("does-not-exist",),
                        prompt_template="{review_categories}\n{diff}",
                        outputs=("comments",),
                    )
                ],
                category_catalog=DEFAULT_CATEGORY_CATALOG,
            )
        # Override forbids position
        with self.assertRaisesRegex(ReviewInputError, "must not specify position"):
            StageOverlay(
                id="bad-pos",
                action="override",
                target="default-review",
                position="after",
            )
        # Unknown provider_profile fails closed
        with self.assertRaisesRegex(ReviewInputError, "unknown"):
            StageOverlay(
                id="bad-prof",
                action="override",
                target="default-review",
                provider_profile="nonexistent-profile",
            )
        # Incompatible outputs
        with self.assertRaisesRegex(ReviewInputError, "invalid stage overlay output"):
            StageOverlay(
                id="bad-out",
                action="insert",
                target="default-review",
                position="after",
                name="Bad Out",
                prompt_template="{diff}",
                outputs=("bogus",),
            )
        # Unsupported placeholder
        with self.assertRaisesRegex(ReviewInputError, "unsupported placeholder"):
            apply_stage_overlays(
                DEFAULT_STAGES,
                [
                    StageOverlay(
                        id="bad-ph",
                        action="insert",
                        target="default-review",
                        position="after",
                        name="Bad PH",
                        prompt_template="{nope}",
                        outputs=("comments",),
                    )
                ],
                category_catalog=DEFAULT_CATEGORY_CATALOG,
            )

    def test_symlink_and_mutual_exclusion_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stages_dir = root / "stages"
            overlays_dir = root / "stage-overlays"
            _write_json(
                stages_dir / "01.json",
                {
                    "name": "Custom",
                    "prompt_template": "{diff}",
                    "outputs": ["summary"],
                },
            )
            _write_json(
                overlays_dir / "01.json",
                {
                    "schema": "sensei.review.stage-overlay/1.0",
                    "id": "extra",
                    "action": "insert",
                    "target": "default-review",
                    "position": "after",
                    "name": "Extra",
                    "prompt_template": "{diff}",
                    "outputs": ["comments"],
                },
            )
            with self.assertRaisesRegex(ReviewInputError, "cannot both be specified"):
                load_stages_with_overlays(
                    stages_dir=stages_dir,
                    stage_overlays_dir=overlays_dir,
                    categories_dir=None,
                )

            # Symlink file inside overlays dir rejected.
            sym_dir = root / "sym-overlays"
            sym_dir.mkdir()
            (sym_dir / "01.json").symlink_to(overlays_dir / "01.json")
            with self.assertRaisesRegex(ReviewInputError, "regular files"):
                load_stage_overlays_from_dir(sym_dir)

            # Conventional .reviewsensei/{stages,stage-overlays} mutual exclusion.
            repo = root / "repo"
            (repo / ".reviewsensei" / "stages").mkdir(parents=True)
            (repo / ".reviewsensei" / "stage-overlays").mkdir(parents=True)
            _write_json(
                repo / ".reviewsensei" / "stages" / "01.json",
                {"name": "S", "prompt_template": "{diff}", "outputs": ["summary"]},
            )
            _write_json(
                repo / ".reviewsensei" / "stage-overlays" / "01.json",
                {
                    "schema": "sensei.review.stage-overlay/1.0",
                    "id": "o",
                    "action": "insert",
                    "target": "default-review",
                    "position": "after",
                    "name": "O",
                    "prompt_template": "{diff}",
                    "outputs": ["comments"],
                },
            )
            from dataclasses import replace

            cfg = replace(default_configuration(), root=repo)
            with self.assertRaisesRegex(ConfigurationError, "cannot both be present"):
                customization_directories(cfg)

    def test_doctor_validates_stage_overlays_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overlays_dir = root / "stage-overlays"
            _write_json(
                overlays_dir / "01.json",
                {
                    "schema": "sensei.review.stage-overlay/1.0",
                    "id": "extra-pass",
                    "action": "insert",
                    "target": "default-review",
                    "position": "after",
                    "name": "Extra Pass",
                    "category_ids": ["tests"],
                    "outputs": ["comments"],
                    "prompt_template": "Verify:\n{review_categories}\n{review_context}\n{diff}\n",
                },
            )
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("REVIEWSENSEI_PROVIDER_MODE", None)
                os.environ.pop("REVIEWSENSEI_CLOUD_MODEL", None)
                report = run_doctor(stage_overlays_dir=overlays_dir)
            checks = {c["name"]: c for c in report["checks"]}
            self.assertEqual(checks["stage-overlays"]["status"], "pass")

            # Invalid overlay reports action status without network calls.
            bad_dir = root / "bad-overlays"
            _write_json(
                bad_dir / "01.json",
                {
                    "schema": "sensei.review.stage-overlay/1.0",
                    "id": "bad",
                    "action": "override",
                    "target": "missing-target",
                },
            )
            bad_report = run_doctor(stage_overlays_dir=bad_dir)
            bad_checks = {c["name"]: c for c in bad_report["checks"]}
            self.assertEqual(bad_checks["stage-overlays"]["status"], "action")

    def test_hosted_v6_resolve_stages_applies_overlays_and_updates_digest(self) -> None:
        from review_sensei_github.v6_fresh_analysis.git_inventory import (
            _resolve_trusted_v6_stages,
            compute_trusted_policy_and_config_digests,
        )

        with tempfile.TemporaryDirectory() as tmp:
            policy_root = Path(tmp)
            (policy_root / ".reviewsensei.yml").write_text(
                "schema: 1\ninference:\n  backend: cloud-ollama\n  model: deepseek-v4.1-flash:cloud\n",
                encoding="utf-8",
            )
            cfg = load_configuration(policy_root / ".reviewsensei.yml")
            base_stages = _resolve_trusted_v6_stages(cfg, policy_root=policy_root)
            self.assertEqual(base_stages, DEFAULT_STAGES)
            _, base_cfg_digest = compute_trusted_policy_and_config_digests(
                cfg, policy_root=policy_root
            )

            overlays_dir = policy_root / ".reviewsensei" / "stage-overlays"
            _write_json(
                overlays_dir / "01-overlay.json",
                {
                    "schema": "sensei.review.stage-overlay/1.0",
                    "id": "doc-check",
                    "action": "insert",
                    "target": "default-review",
                    "position": "after",
                    "name": "Doc Integrity",
                    "category_ids": ["maintainability"],
                    "outputs": ["comments"],
                    "prompt_template": "Docs:\n{review_categories}\n{review_context}\n{diff}\n",
                },
            )
            overlaid_stages = _resolve_trusted_v6_stages(cfg, policy_root=policy_root)
            self.assertEqual(
                [s.stable_id for s in overlaid_stages],
                ["default-review", "doc-check"],
            )
            _, overlaid_cfg_digest = compute_trusted_policy_and_config_digests(
                cfg, policy_root=policy_root
            )
            self.assertNotEqual(base_cfg_digest, overlaid_cfg_digest)

            # Replay yields identical digest.
            _, replay_cfg_digest = compute_trusted_policy_and_config_digests(
                cfg, policy_root=policy_root
            )
            self.assertEqual(overlaid_cfg_digest, replay_cfg_digest)


if __name__ == "__main__":
    unittest.main()
