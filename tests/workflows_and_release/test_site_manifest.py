from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "docs" / "site" / "data" / "site-manifest.json"
SCHEMA_PATH = ROOT / "docs" / "site" / "schemas" / "site-manifest.schema.json"


def _load_module(name: str):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


validate_module = _load_module("validate_site_manifest")
build_module = _load_module("build_site_pages")


class SiteManifestValidationTests(unittest.TestCase):
    def test_committed_manifest_passes(self) -> None:
        document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        validated = validate_module.validate_site_manifest(
            document, root=ROOT, schema=schema
        )
        self.assertLessEqual(
            tuple(map(int, validated["release_facts"]["version"].split("."))),
            tuple(map(int, validate_module.project_version(ROOT).split("."))),
        )

    def test_source_site_may_lag_next_package_version_but_not_its_own_tag(self):
        document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        document["release_facts"].update(version="0.1.2", tag="v0.1.2")
        validate_module.validate_site_manifest(document, root=ROOT, schema=schema)
        document["release_facts"]["tag"] = "v0.1.3"
        with self.assertRaises(validate_module.SiteManifestError):
            validate_module.validate_site_manifest(document, root=ROOT, schema=schema)

    def test_wrong_release_version_is_rejected(self) -> None:
        document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        document["release_facts"]["version"] = "9.9.9"
        document["release_facts"]["tag"] = "v9.9.9"
        with self.assertRaises(validate_module.SiteManifestError):
            validate_module.validate_site_manifest(document, root=ROOT, schema=schema)

    def load(self):
        return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    def test_independent_states_render_in_both_tables(self):
        class TableRows(HTMLParser):
            def __init__(self):
                super().__init__()
                self.rows, self.current = [], None

            def handle_starttag(self, tag, attrs):
                if tag == "tr":
                    self.current = []

            def handle_endtag(self, tag):
                if tag == "tr":
                    self.rows.append(self.current)
                    self.current = None

            def handle_data(self, text):
                if self.current is not None:
                    self.current.append(text)

        # `wheel_contains_route` (True/False/None -> Present/Absent/Unverified)
        # and `hosted_route` ("eligible"/"not-routed"/"unverified" ->
        # Eligible/No route/Unverified) render in separate columns.
        valid_cases = (
            {
                "row_index": 0,
                "wheel_contains_route": None,
                "hosted_route": "eligible",
                "expected": [
                    "Implemented",
                    "Unverified",
                    "Eligible",
                    "Unverified",
                    "Unverified",
                ],
            },
            {
                "row_index": 0,
                "wheel_contains_route": True,
                "hosted_route": "eligible",
                "expected": [
                    "Implemented",
                    "Present",
                    "Eligible",
                    "Unverified",
                    "Unverified",
                ],
            },
            {
                "row_index": 8,
                "wheel_contains_route": True,
                "hosted_route": "not-routed",
                "expected": [
                    "Implemented",
                    "Present",
                    "No route",
                    "Unverified",
                    "Unverified",
                ],
            },
        )
        for case in valid_cases:
            with self.subTest(
                row_index=case["row_index"],
                wheel_contains_route=case["wheel_contains_route"],
                hosted_route=case["hosted_route"],
            ):
                case_data = self.load()
                row = case_data["providers"][case["row_index"]]
                row.update(
                    wheel_contains_route=case["wheel_contains_route"],
                    hosted_route=case["hosted_route"],
                )
                validate_module.validate_site_manifest(case_data)
                for render in (
                    build_module.render_providers_page,
                    build_module.render_releases_page,
                ):
                    parser = TableRows()
                    parser.feed(render(case_data))
                    self.assertEqual(
                        next(
                            r
                            for r in parser.rows
                            if r[0] == f"{row['title']} · {row['role']}"
                        ),
                        [f"{row['title']} · {row['role']}", *case["expected"]],
                    )

        # The inspected wheel contains all ten adapters by role. Check `Absent` rendering
        # against a fresh per-case manifest copy and a lock copy lacking the adapter.
        proof_module = _load_module("site_claim_evidence")
        base_lock = json.loads(
            (ROOT / "scripts/site_evidence/cutoff.json").read_text(encoding="utf-8")
        )
        absent_cases = (
            {
                "row_index": 3,
                "hosted_route": "unverified",
                "expected": [
                    "Implemented",
                    "Absent",
                    "Unverified",
                    "Unverified",
                    "Unverified",
                ],
            },
            {
                "row_index": 8,
                "hosted_route": "not-routed",
                "expected": [
                    "Implemented",
                    "Absent",
                    "No route",
                    "Unverified",
                    "Unverified",
                ],
            },
        )
        for case in absent_cases:
            with self.subTest(
                row_index=case["row_index"],
                wheel_contains_route=False,
                hosted_route=case["hosted_route"],
            ):
                case_data = self.load()
                row = case_data["providers"][case["row_index"]]
                row.update(
                    wheel_contains_route=False,
                    hosted_route=case["hosted_route"],
                )
                lock_copy = json.loads(json.dumps(base_lock))
                lock_copy["wheel"]["registry"][row["role"]] = [
                    name
                    for name in lock_copy["wheel"]["registry"][row["role"]]
                    if name != row["adapter"]
                ]
                proof_module._check(
                    case_data, lock_copy, ROOT / "scripts/site_evidence"
                )
                for render in (
                    build_module.render_providers_page,
                    build_module.render_releases_page,
                ):
                    parser = TableRows()
                    parser.feed(render(case_data))
                    self.assertEqual(
                        next(
                            r
                            for r in parser.rows
                            if r[0] == f"{row['title']} · {row['role']}"
                        ),
                        [f"{row['title']} · {row['role']}", *case["expected"]],
                    )

    def test_observation_is_bound_to_role_model_destination_and_workflow(self):
        data = self.load()
        row = data["providers"][1]
        obs = dict(
            run_id=1234,
            run_attempt=2,
            workflow_commit=data["support_snapshot"]["workflow"]["commit"],
            config_sha256="a" * 64,
            role=row["role"],
            adapter=row["adapter"],
            profile=row["profile"],
            credential_ref=row["credential_ref"],
            model=row["model"],
            destination=row["destination"],
        )
        row["qualification"] = obs
        # Previously the invented run and an arbitrary 64-digit config digest
        # passed as hosted qualification. Plausible shape is not evidence.
        with self.assertRaisesRegex(
            validate_module.SiteManifestError, "installed deployment"
        ):
            validate_module.validate_site_manifest(data)
        for field, value in (
            ("role", "primary"),
            ("model", "other"),
            ("profile", "other"),
            ("destination", "https://other.example"),
            ("workflow_commit", "f" * 40),
            ("config_sha256", "missing"),
            ("run_id", 0),
        ):
            with self.subTest(field=field):
                row["qualification"] = {**obs, field: value}
                with self.assertRaises(validate_module.SiteManifestError):
                    validate_module.validate_site_manifest(data)
        row.update(qualification=obs, hosted_route="unverified")
        with self.assertRaises(validate_module.SiteManifestError):
            validate_module.validate_site_manifest(data)

    def test_core_versions_do_not_promote_role_support(self):
        data = self.load()
        rows = {r["id"]: r for r in data["providers"]}
        self.assertTrue(rows["ollama-cloud-primary"]["wheel_contains_route"])
        self.assertTrue(rows["ollama-cloud-decision"]["wheel_contains_route"])
        self.assertTrue(rows["gemini-decision"]["wheel_contains_route"])
        self.assertEqual(rows["gemini-decision"]["hosted_route"], "not-routed")
        self.assertIsNone(rows["ollama-cloud-decision"]["qualification"])
        for key in ("ollama-cloud-decision", "openrouter-decision"):
            with self.subTest(key=key):
                rows[key]["status_labels"] = ["supported"]
                with self.assertRaisesRegex(
                    validate_module.SiteManifestError, "status_labels"
                ):
                    validate_module.validate_site_manifest(data)
                del rows[key]["status_labels"]

    def test_missing_snapshot_never_inherits_release_identity(self):
        data = self.load()
        data["support_snapshot"].update(wheel=None, workflow=None)
        for row in data["providers"]:
            row.update(wheel_contains_route=None, hosted_route="unverified")
        validate_module.validate_site_manifest(data)
        rendered = build_module.render_releases_page(data)
        self.assertIn("<dt>Published wheel inspected</dt><dd>Unverified</dd>", rendered)
        self.assertIn("<dt>Signed workflow inspected</dt><dd>Unverified</dd>", rendered)
        row = data["providers"][0]
        for mutation, error in (
            ({"wheel_contains_route": True}, "requires an exact wheel"),
            ({"wheel_contains_route": False}, "requires an exact wheel"),
            ({"hosted_route": "eligible"}, "requires a signed workflow"),
            ({"hosted_route": "not-routed"}, "requires a signed workflow"),
        ):
            with (
                self.subTest(mutation=mutation),
                self.assertRaisesRegex(validate_module.SiteManifestError, error),
            ):
                row.update(wheel_contains_route=None, hosted_route="unverified")
                row.update(mutation)
                validate_module.validate_site_manifest(data)

    def test_invalid_identity_and_contradictory_states_rejected(self):
        for mutation in (
            lambda d: d["providers"].append(dict(d["providers"][0])),
            lambda d: d["providers"].append({**d["providers"][0], "id": "alias"}),
            lambda d: d["providers"][0].update(source_path="does/not/exist.py"),
            lambda d: d["providers"][0].update(source_path="../outside.py"),
            lambda d: d["providers"][0].update(adapter="missing-adapter"),
            lambda d: d["providers"][1].update(selection="default"),
            lambda d: d["providers"][1].update(adapter="missing-decision"),
            lambda d: d["providers"][1].update(
                destination="https://example.com:99999/path"
            ),
            lambda d: d["providers"][1].update(
                destination="https://token@wrong.example"
            ),
            lambda d: d["support_snapshot"]["workflow"].update(tag_object="v6"),
            lambda d: d["support_snapshot"]["wheel"].update(sha256="0.9.2"),
            lambda d: d["support_snapshot"]["wheel"].update(version="0.8.0"),
        ):
            data = self.load()
            mutation(data)
            with (
                self.subTest(mutation=mutation),
                self.assertRaises(validate_module.SiteManifestError),
            ):
                validate_module.validate_site_manifest(data)

    def test_missing_npm_launcher_is_rejected(self) -> None:
        document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pyproject.toml").write_text(
                (ROOT / "pyproject.toml").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            with self.assertRaises(validate_module.SiteManifestError):
                validate_module.validate_site_manifest(
                    document, root=root, schema=schema
                )

    def test_mismatched_npm_version_is_rejected(self) -> None:
        document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        document["release_facts"]["version"] = validate_module.project_version(ROOT)
        document["release_facts"]["tag"] = f"v{validate_module.project_version(ROOT)}"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pyproject.toml").write_text(
                (ROOT / "pyproject.toml").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            launcher = root / "packages" / "npm" / "cli"
            launcher.mkdir(parents=True)
            (launcher / "package.json").write_text(
                '{"name":"@reviewsensei/cli","version":"9.9.9"}',
                encoding="utf-8",
            )
            with self.assertRaises(validate_module.SiteManifestError):
                validate_module.validate_site_manifest(
                    document, root=root, schema=schema
                )

    def test_mismatched_release_tag_is_rejected(self) -> None:
        document = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        document["release_facts"]["tag"] = "v0.0.0"
        with self.assertRaises(validate_module.SiteManifestError):
            validate_module.validate_site_manifest(document, root=ROOT, schema=schema)

    def test_registered_provider_names_respect_root_override(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            registry = root / "src" / "review_sensei" / "providers"
            registry.mkdir(parents=True)
            (registry / "registry.py").write_text(
                'registry.register("fixture", lambda settings: None)\n',
                encoding="utf-8",
            )
            names = validate_module.registered_provider_names(root)
            self.assertEqual(names, frozenset({"fixture"}))

    def test_validate_script_exits_zero(self) -> None:
        self.assertEqual(validate_module.main([]), 0)

    def test_build_generates_provider_and_release_pages(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            providers = directory / "providers" / "index.html"
            releases = directory / "releases" / "index.html"
            build_module.build_site_pages(
                manifest_path=MANIFEST_PATH,
                providers_output=providers,
                releases_output=releases,
            )
            provider_html = providers.read_text(encoding="utf-8")
            release_html = releases.read_text(encoding="utf-8")
            self.assertIn("Ollama (local)", provider_html)
            self.assertIn("OpenRouter", provider_html)
            self.assertIn("Observed hosted qualification", provider_html)
            self.assertIn("Google Gemini", provider_html)
            self.assertIn(
                f"Version {json.loads(MANIFEST_PATH.read_text())['release_facts']['version']}",
                release_html,
            )
            self.assertIn("review-sensei-v6.yml", release_html)

    def test_all_visible_role_links_resolve_at_the_documented_source_cutoff(self):
        data = self.load()
        provider_page = build_module.render_providers_page(data)
        release_page = build_module.render_releases_page(data)
        for row in data["providers"]:
            anchor = f"/providers/#{row['id']}"
            self.assertEqual(provider_page.count(f'id="{row["id"]}"'), 1)
            for page in (provider_page, release_page):
                self.assertIn(f'href="{anchor}"', page)
                self.assertIn(
                    f"/blob/{data['support_snapshot']['source_commit']}/{row['source_path']}",
                    page,
                )
        # The signed workflow can advance independently of a published wheel.
        snapshot = data["support_snapshot"]
        workflow = snapshot["workflow"]
        for page in (provider_page, release_page):
            self.assertIn(f"/tree/{snapshot['source_commit']}", page)
            self.assertIn(f"/blob/{workflow['commit']}/{workflow['path']}", page)
            self.assertIn(f"/git/tags/{workflow['tag_object']}", page)
            self.assertIn(snapshot["wheel"]["sha256"], page)
            self.assertIn(snapshot["wheel"]["filename"], page)
        self.assertIn("SHA-256", release_page)
        self.assertNotIn(
            'href="https://github.com/malsabbagh/review-sensei/tree/v6"', release_page
        )

    def test_rendering_keeps_source_and_workflow_pins_independent(self) -> None:
        # Use distinct test inputs even when both channels happen to coincide.
        data = self.load()
        snapshot = data["support_snapshot"]
        source, workflow, tag = "1" * 40, "2" * 40, "3" * 40
        snapshot["source_commit"] = source
        snapshot["workflow"].update(commit=workflow, tag_object=tag)
        path = snapshot["workflow"]["path"]
        adapter = data["providers"][0]["source_path"]
        for render in (
            build_module.render_providers_page,
            build_module.render_releases_page,
        ):
            with self.subTest(page=render.__name__):
                page = render(data)
                self.assertIn(f"/blob/{source}/{adapter}", page)
                self.assertIn(f"/blob/{workflow}/{path}", page)
                self.assertIn(f"/git/tags/{tag}", page)
                self.assertNotIn(f"/blob/{source}/{path}", page)
                self.assertNotIn(f"/blob/{workflow}/{adapter}", page)

    def test_committed_site_pages_match_manifest(self) -> None:
        build_module.check_site_pages(manifest_path=MANIFEST_PATH)

    def test_missing_committed_site_page_reports_stale_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            providers = directory / "providers" / "index.html"
            releases = directory / "releases" / "index.html"
            with self.assertRaisesRegex(ValueError, "missing: .*providers"):
                build_module.check_site_pages(
                    manifest_path=MANIFEST_PATH,
                    providers_output=providers,
                    releases_output=releases,
                )


if __name__ == "__main__":
    unittest.main()
