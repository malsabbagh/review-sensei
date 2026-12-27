"""Check the getting-started page and execute its one-shot CLI instructions."""

from __future__ import annotations

import io
import json
import os
import re
import shlex
import subprocess
import tempfile
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import Mock, patch

from review_sensei.cli import main
from review_sensei.models import ProviderResponse
from review_sensei.schemas import validate_public_document
from tests.cli.test_local_cli_contract import clean_host_environment
from tests.support.provider_common_flow_contract import recording_ollama

REPO_ROOT = Path(__file__).resolve().parents[2]
GETTING_STARTED = REPO_ROOT / "docs" / "site" / "getting-started" / "index.html"

PATH_LABELS = (
    "App-assisted GitHub reviews",
    "Local CLI",
)

MATRIX_TERMS = (
    "github.automatic_reviews",
    "github.writes",
    "github.reviews",
    "github.mentions",
    "github.learning",
    "github.artifacts",
)

SITE_VERSION = json.loads(
    (REPO_ROOT / "docs/site/data/site-manifest.json").read_text(encoding="utf-8")
)["release_facts"]["version"]
VERSION_PATTERNS = (
    re.compile(r"review-sensei==" + re.escape(SITE_VERSION)),
    re.compile(r"review-sensei\s+" + re.escape(SITE_VERSION)),
    re.compile(r"@reviewsensei/cli@" + re.escape(SITE_VERSION)),
    re.compile(r"REVIEWSENSEI_VERSION=" + re.escape(SITE_VERSION)),
)

# Patterns that would indicate a credential value leaked into static docs.
CREDENTIAL_VALUE_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"gho_[A-Za-z0-9]{20,}"),
    re.compile(r"ghs_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"OLLAMA_API_KEY\s*=\s*['\"]?[A-Za-z0-9_\-]{8,}"),
    re.compile(r"GITHUB_TOKEN\s*=\s*['\"]?[A-Za-z0-9_\-]{8,}"),
    re.compile(r"OPENAI_API_KEY\s*=\s*['\"]?[A-Za-z0-9_\-]{8,}"),
)


class GettingStartedSiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = GETTING_STARTED.read_text(encoding="utf-8")
        cls.lower_html = cls.html.casefold()

    def test_page_exists(self) -> None:
        self.assertTrue(GETTING_STARTED.is_file(), "getting-started page must exist")

    def test_contains_all_three_paths(self) -> None:
        for label in PATH_LABELS:
            self.assertIn(label, self.html, f"missing installation path: {label}")

    def test_quickstart_precedes_matrix_and_quarantines_legacy_v5(self):
        self.assertLess(
            self.html.index('id="paths"'),
            self.html.index('id="matrix"'),
            "installation paths must appear before the configuration matrix",
        )
        app_panel = self.html.split('id="panel-app"', 1)[1].split('id="panel-cli"', 1)[
            0
        ]
        self.assertIn("review-sensei-v6.yml@v6-stable", app_panel)
        self.assertIn("docs/operations-and-migration.md", app_panel)
        self.assertNotIn("curl --fail", self.html)
        self.assertNotIn("The v6 callable builds its own runtime", self.html)

    def test_setup_can_be_read_before_script_enhancement(self) -> None:
        class StaticTags(HTMLParser):
            def __init__(self):
                super().__init__()
                self.elements = []

            def handle_starttag(self, tag, attrs):
                self.elements.append((tag, dict(attrs)))

        tags = StaticTags()
        tags.feed(self.html)
        by_id = {
            attrs["id"]: (tag, attrs) for tag, attrs in tags.elements if "id" in attrs
        }
        self.assertEqual(len(by_id), sum("id" in attrs for _, attrs in tags.elements))
        for name in ("app", "cli"):
            tab, attrs = by_id[f"tab-{name}"]
            self.assertEqual(tab, "a")
            self.assertEqual(attrs["href"], f"#panel-{name}")
            panel, attrs = by_id[f"panel-{name}"]
            self.assertEqual(panel, "section")
            self.assertNotIn("hidden", attrs)
            self.assertEqual(by_id[attrs["aria-labelledby"]][0], "h3")
        for tag, attrs in tags.elements:
            if tag == "a" and attrs.get("href", "").startswith("#"):
                self.assertIn(attrs["href"][1:], by_id)
            if "data-copy" in attrs:
                self.assertIn("hidden", attrs)
                self.assertEqual(by_id[attrs["data-copy"]][0], "pre")

    def test_contains_control_matrix_terms(self) -> None:
        for term in MATRIX_TERMS:
            self.assertIn(
                term.casefold(),
                self.lower_html,
                f"missing control matrix term: {term}",
            )

    def test_snippets_reference_released_version(self) -> None:
        matched = [
            pattern.pattern for pattern in VERSION_PATTERNS if pattern.search(self.html)
        ]
        self.assertTrue(
            matched,
            f"page must reference the source site's release version {SITE_VERSION}",
        )

    def test_npm_copy_block_preserves_the_version_in_static_html(self) -> None:
        # The public edge treats "cli@0.9.2" like an email. Without the scoped
        # exception, readers that do not run its decoder see [email protected].
        block = re.search(r'<pre [^>]*id="cmd-cli-npm">(.*?)</pre>', self.html, re.S)
        self.assertIsNotNone(block)
        protected = re.fullmatch(
            r"<!--email_off-->(.*?)<!--/email_off-->", block[1], re.S
        )
        self.assertIsNotNone(
            protected, "keep the npm example readable without JavaScript"
        )
        commands = re.sub(r"<!--.*?-->", "", protected[1], flags=re.S).replace(
            "\\\n", " "
        )
        launches = [shlex.split(line) for line in commands.strip().splitlines()]
        self.assertEqual(
            [line[:3] for line in launches],
            [["npx", "--yes", f"@reviewsensei/cli@{SITE_VERSION}"]] * 3,
        )

    def test_displayed_cli_commands_produce_a_review_on_a_fresh_branch(self) -> None:
        def commands(block_id):
            block = re.search(
                rf'<pre [^>]*id="{block_id}">(.*?)</pre>', self.html, re.S
            )
            self.assertIsNotNone(block, block_id)
            return unescape(block[1]).strip().splitlines()

        preview = commands("cmd-cli-plan")
        review = commands("cmd-cli-review")
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for line in preview + review:
            self.assertIn(line, readme)

        def execute(lines):
            for line in lines:
                command, *arguments = shlex.split(line)
                self.assertEqual(command, "review-sensei")
                errors = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(errors):
                    self.assertEqual(main(arguments), 0, f"{line}\n{errors.getvalue()}")

        response = ProviderResponse(
            text=json.dumps({"summary": "Adds greeting text.", "comments": []}),
            provider="ollama",
            model="qwen3.5:4b",
        )
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            generate = Mock(return_value=response)
            with (
                chdir(work),
                patch.dict(os.environ, clean_host_environment(work), clear=True),
                recording_ollama(generate),
            ):

                def git(*args):
                    subprocess.run(
                        [
                            "git",
                            "-c",
                            "user.name=Fixture",
                            "-c",
                            "user.email=fixture@example.invalid",
                            *args,
                        ],
                        check=True,
                        capture_output=True,
                    )

                git("init", "--initial-branch=main")
                git("commit", "--allow-empty", "-m", "Initial commit")
                git("checkout", "-b", "first-review")
                Path("greeting.txt").write_text("Hello!\n", encoding="utf-8")
                git("add", "greeting.txt")
                git("commit", "-m", "Add a greeting")
                execute(preview)
                generate.assert_not_called()
                self.assertFalse(Path("review.json").exists())
                execute(review)
                self.assertIn("greeting.txt", generate.call_args.args[0].prompt)
                result = json.loads(Path("review.json").read_text(encoding="utf-8"))
                validate_public_document(result, "review-result")
                self.assertIn("Adds greeting text.", result["summary"])

    def test_first_review_diagnostics_never_probe_or_expose_credentials(self) -> None:
        section = re.search(
            r'<section id="review-provider">(.*?)</section>', self.html, re.S
        )
        self.assertIsNotNone(section)
        commands = [
            shlex.split(unescape(text))
            for text in re.findall(r"<code>([^<]+)</code>", section[1])
            if "review-sensei" in text
        ]
        self.assertEqual(
            commands,
            [
                ["review-sensei", "doctor", "--json"],
                [
                    "review-sensei",
                    "plan",
                    "--diff",
                    "pr.patch",
                    "--json",
                ],
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            fixture = "first-review-test-value"
            env = {
                **clean_host_environment(work),
                "REVIEWSENSEI_PROVIDER": "openrouter",
                "REVIEWSENSEI_MODEL": "example/fixture",
                # A credential for a different route cannot satisfy this one.
                "OLLAMA_API_KEY": fixture + "-other",
            }
            with (
                chdir(work),
                patch("socket.socket.connect", side_effect=AssertionError("network")),
                patch(
                    "socket.socket.connect_ex", side_effect=AssertionError("network")
                ),
            ):
                Path("pr.patch").write_bytes(
                    (
                        REPO_ROOT
                        / "tests/fixtures/standalone-smoke/blocking-review.patch"
                    ).read_bytes()
                )
                for present in (False, True):
                    selected = {"OPENROUTER_API_KEY": fixture} if present else {}
                    for _, *args in commands:
                        with (
                            self.subTest(command=args[0], credential=present),
                            patch.dict(os.environ, env | selected, clear=True),
                        ):
                            with (
                                redirect_stdout(io.StringIO()) as out,
                                redirect_stderr(io.StringIO()) as err,
                            ):
                                status = main(args)
                            report = json.loads(out.getvalue())
                            if args[0] == "doctor":
                                checks = {
                                    (c["name"], c["status"]) for c in report["checks"]
                                }
                                self.assertNotIn(
                                    "automation-admission",
                                    {c["name"] for c in report["checks"]},
                                )
                                if present:
                                    self.assertEqual(status, 0)
                                    self.assertEqual(report["status"], "pass")
                                else:
                                    self.assertEqual(status, 2)
                                    self.assertIn(
                                        (
                                            "credential",
                                            "action",
                                        ),
                                        checks,
                                    )
                            else:
                                self.assertEqual(status, 0)
                                self.assertEqual(report["status"], "ready")
                                self.assertIs(report["diff"]["supplied"], True)
                                self.assertEqual(report["diff"]["status"], "ready")
                                self.assertGreater(report["diff"]["files"], 0)
                                self.assertEqual(
                                    report["operations"]["provider_calls"], 0
                                )
                                self.assertEqual(
                                    report["operations"]["github_writes"], 0
                                )
                            cfg = report["provider_configuration"]
                            self.assertEqual(cfg["model"], "example/fixture")
                            self.assertEqual(
                                cfg["credential_env"], "OPENROUTER_API_KEY"
                            )
                            self.assertIs(cfg["credential_present"], present)
                            self.assertNotIn(fixture, out.getvalue() + err.getvalue())
                self.assertEqual({p.name for p in work.iterdir()}, {"pr.patch"})

    def test_no_credential_values(self) -> None:
        for pattern in CREDENTIAL_VALUE_PATTERNS:
            self.assertIsNone(
                pattern.search(self.html),
                f"possible credential value matched: {pattern.pattern}",
            )

    def test_sitemap_includes_getting_started(self) -> None:
        sitemap = (REPO_ROOT / "docs" / "site" / "sitemap.xml").read_text(
            encoding="utf-8"
        )
        self.assertIn("https://reviewsensei.dev/getting-started/", sitemap)


if __name__ == "__main__":
    unittest.main()
