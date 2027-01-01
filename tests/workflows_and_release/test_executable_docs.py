"""Executable checks that current instructions match the installed artifacts.

Slice G requires that the actual README, site, config, and help snippets
execute against the selected installed artifacts, so this module does not
inspect documentation as prose:

* configuration snippets are loaded by the packaged configuration loader, so a
  documentation-only field or a snippet that is not a valid document fails;
* documented command lines are fed to the packaged CLI parsers, so a renamed or
  removed flag fails;
* the offline, side-effect-free commands the documentation shows are really
  executed as subprocesses, so a changed exit contract fails.

No check performs a provider call, a network request, or a GitHub write.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from html import unescape
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]

README = ROOT / "README.md"
INSTALLATION = ROOT / "docs" / "installation.md"
PUBLIC_CONTRACTS = ROOT / "docs" / "public-contracts.md"
GETTING_STARTED = ROOT / "docs" / "site" / "getting-started" / "index.html"
AGENT_SKILLS = ROOT / ".agents" / "skills"
LOCAL_SKILL = AGENT_SKILLS / "local-reviewsensei" / "SKILL.md"
LOCAL_SKILL_EXAMPLES = (
    AGENT_SKILLS / "local-reviewsensei" / "references" / "examples.md"
)
LOCAL_SKILL_INSTALL = AGENT_SKILLS / "local-reviewsensei" / "references" / "install.md"
GITHUB_SKILL_EXAMPLES = (
    AGENT_SKILLS / "github-reviewsensei" / "references" / "examples.md"
)
GITHUB_SKILL_INSTALL = (
    AGENT_SKILLS / "github-reviewsensei" / "references" / "install.md"
)
GITHUB_SETUP = AGENT_SKILLS / "github-reviewsensei" / "references" / "setup.md"
GITHUB_COMMANDS = AGENT_SKILLS / "github-reviewsensei" / "references" / "commands.md"
CANONICAL_V6_CALLER = (
    AGENT_SKILLS
    / "migrate-reviewsensei-v6"
    / "resources"
    / "review-sensei-review-v6.yml"
)

FENCE = re.compile(r"^ {0,3}```([A-Za-z0-9_-]*)\s*$")
COMMAND_BLOCK = re.compile(r'<pre class="command"[^>]*>(.*?)</pre>', re.DOTALL)
REVIEW_SENSEI_LINE = "review-sensei "

# Documented commands are parsed against the parser that owns their first
# token; the default (no subcommand) review command uses the main parser.
# Hosted commands live on review-sensei-github and are not engine parsers.
COMMAND_PARSERS = {
    "config": "_config_parser",
    "doctor": "_doctor_parser",
    "plan": "_plan_parser",
    "prepare-diff": "_prepare_diff_parser",
    "evaluate": "_evaluate_parser",
    "evaluate-convergence": "_evaluate_convergence_parser",
    "learnings": "_learnings_parser",
    "promotion": "_promotion_parser",
}
HOSTED_COMMAND_PARSERS = {
    "host-plan": "host_plan_parser",
    "github": "github_parser",
    "resolve-hosted-openrouter": "resolve_hosted_openrouter_parser",
}

# Documented placeholders stand in for operator values; parsing never touches
# the path or file a snippet names.
PLACEHOLDERS = {
    "<base>": "a" * 40,
    "<head>": "b" * 40,
    "<trusted-base-commit-sha>": "c" * 40,
    "/path/to/target-branch": "/tmp/target-branch",
    "/path/to/target-branch-checkout": "/tmp/target-branch",
}


def _fenced_blocks(path: Path, tag: str, *, section: str | None = None):
    """Yield fenced blocks of the requested language, optionally in one section."""

    lines = path.read_text(encoding="utf-8").splitlines()
    if section is not None:
        start = lines.index(f"## {section}") + 1
        end = next(
            (i for i in range(start, len(lines)) if lines[i].startswith("## ")),
            len(lines),
        )
        lines = lines[start:end]
    index = 0
    while index < len(lines):
        match = FENCE.match(lines[index])
        if match is None or match.group(1) != tag:
            index += 1
            continue
        body: list[str] = []
        index += 1
        while index < len(lines) and FENCE.match(lines[index]) is None:
            body.append(lines[index])
            index += 1
        index += 1
        yield "\n".join(body)


def _command_blocks(path: Path):
    """Yield the bodies of the site page's copyable command blocks."""

    text = path.read_text(encoding="utf-8")
    for block in COMMAND_BLOCK.findall(text):
        yield unescape(block)


def _documented_commands(path: Path, blocks):
    """Join documented invocations, folding ``\\`` and flag continuations."""

    produced: list[str] = []
    current: str | None = None
    for block in blocks:
        for line in block.splitlines():
            stripped = line.strip()
            if stripped.startswith(REVIEW_SENSEI_LINE):
                if current:
                    produced.append(current)
                current = stripped
            elif current and (stripped.startswith("-") or current.endswith("\\")):
                current = current.rstrip("\\").rstrip() + " " + stripped
            else:
                if current:
                    produced.append(current)
                current = None
    if current:
        produced.append(current)
    return produced


def _documented_command_lines():
    """Every documented ``review-sensei`` invocation, by source document."""

    for path in (README, INSTALLATION, PUBLIC_CONTRACTS, LOCAL_SKILL, GITHUB_SETUP):
        for command in _documented_commands(path, _fenced_blocks(path, "bash")):
            yield path, command
    for command in _documented_commands(
        GETTING_STARTED, _command_blocks(GETTING_STARTED)
    ):
        yield GETTING_STARTED, command


def _configuration_snippets():
    """Yield (document path, snippet text) for every configuration snippet."""

    for path in (README, INSTALLATION, GITHUB_SETUP):
        for body in _fenced_blocks(path, "yaml"):
            yield path, body
    for body in _command_blocks(GETTING_STARTED):
        marker = [
            index
            for index, line in enumerate(body.splitlines())
            if ".reviewsensei.yml" in line
        ]
        if not marker:
            continue
        snippet = "\n".join(body.splitlines()[marker[0] :])
        yield GETTING_STARTED, snippet


def _load_snippet(snippet: str):
    from review_sensei.configuration import parse_configuration_text

    document = snippet
    if not any(line.startswith("schema:") for line in document.splitlines()):
        document = "schema: 1\n" + document
    return parse_configuration_text(document, source="documented snippet")


def _installed_cli():
    from review_sensei import cli

    return cli


def _documented_command_environment() -> dict[str, str]:
    # Test the documented defaults, not a machine's configured routes or credentials.
    provider_prefixes = ("REVIEWSENSEI_", "OLLAMA_", "OPENROUTER_", "OPENAI_")
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(provider_prefixes)
    }
    source_root = os.pathsep.join(
        (
            str(ROOT / "src"),
            str(ROOT / "packages" / "python" / "review-sensei-github" / "src"),
        )
    )
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = (
        source_root if not existing else source_root + os.pathsep + existing
    )
    return environment


class DocumentedCommandParsingTests(unittest.TestCase):
    def test_documented_command_lines_parse_with_the_installed_cli(self) -> None:
        cli = _installed_cli()
        commands = list(_documented_command_lines())
        self.assertTrue(commands, "no documented command lines were extracted")
        for path, command in commands:
            with self.subTest(document=path.name, command=command):
                tokens = shlex.split(command)
                self.assertEqual(tokens[0], "review-sensei")
                self.assertGreater(len(tokens), 1, "snippet names no argument")
                for placeholder, value in PLACEHOLDERS.items():
                    tokens = [
                        value if token == placeholder else token for token in tokens
                    ]
                rest = tokens[1:]
                factory_name = COMMAND_PARSERS.get(rest[0])
                hosted_name = HOSTED_COMMAND_PARSERS.get(rest[0])
                if hosted_name is not None:
                    from review_sensei_github import commands as hosted_commands

                    parser = getattr(hosted_commands, hosted_name)()
                    rest = rest[1:]
                elif factory_name is None:
                    parser = cli._parser()
                else:
                    parser = getattr(cli, factory_name)()
                    rest = rest[1:]
                # argparse exits 2 on an unknown flag and 0 for --help; both
                # are the parser's own verdict on the documented snippet.
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    try:
                        parser.parse_args(rest)
                    except SystemExit as exc:
                        self.assertEqual(exc.code, 0, f"parser rejected: {command}")

    def test_extraction_covers_the_documented_subcommands(self) -> None:
        commands = "\n".join(command for _, command in _documented_command_lines())
        for expected in (
            "review-sensei --version",
            "review-sensei --help",
            "review-sensei --diff ",
            "review-sensei doctor --json",
            "review-sensei prepare-diff ",
            "review-sensei plan ",
            "review-sensei learnings diagnose ",
            "review-sensei evaluate-convergence ",
            "review-sensei resolve-hosted-openrouter ",
        ):
            with self.subTest(snippet=expected):
                self.assertIn(expected, commands)


class DocumentedConfigurationSnippetTests(unittest.TestCase):
    def test_configuration_snippets_load_with_the_packaged_loader(self) -> None:
        snippets = list(_configuration_snippets())
        self.assertTrue(snippets, "no configuration snippets were extracted")
        for path, snippet in snippets:
            with self.subTest(document=path.name, snippet=snippet.splitlines()[0]):
                configuration = _load_snippet(snippet)
                self.assertEqual(configuration.schema, 1)
                for line in snippet.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("backend:"):
                        declared = stripped.split(":", 1)[1].split("#", 1)[0].strip()
                        self.assertEqual(configuration.inference.backend, declared)
                    if stripped.startswith("reviews:"):
                        declared = stripped.split(":", 1)[1].split("#", 1)[0].strip()
                        self.assertEqual(configuration.github.reviews, declared)

    def test_documented_first_review_policies_do_not_publish(self) -> None:
        policies = list(
            _fenced_blocks(
                GITHUB_SETUP, "yaml", section="Example read-only first-review policies"
            )
        )
        self.assertTrue(policies, "no first-review policies were extracted")
        for snippet in policies:
            with self.subTest(policy=snippet):
                self.assertFalse(_load_snippet(snippet).github.writes)

    def test_configuration_snippet_assertions_are_exercised(self) -> None:
        """Guard the extractor: the checked snippets must carry real fields."""

        snippets = "\n".join(body for _, body in _configuration_snippets())
        for expected in ("schema:", "inference:", "backend:", "github:", "reviews:"):
            with self.subTest(field=expected):
                self.assertIn(expected, snippets)


class DocumentedCommandExecutionTests(unittest.TestCase):
    """Run the documented offline commands against the installed package."""

    def _run(self, directory: Path, *arguments: str):
        return subprocess.run(
            [sys.executable, "-m", "review_sensei", *arguments],
            cwd=directory,
            env=_documented_command_environment(),
            capture_output=True,
            text=True,
            timeout=120,
        )

    @staticmethod
    def _write_local_review_route(directory: Path) -> None:
        (directory / ".reviewsensei.yml").write_text(
            "schema: 1\ninference:\n  backend: local-ollama\n  model: qwen3.5:4b\n",
            encoding="utf-8",
        )

    def test_documented_version_and_config_commands_run(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self._write_local_review_route(directory)
            version = self._run(directory, "--version")
            self.assertEqual(version.returncode, 0, version.stderr)
            self.assertRegex(version.stdout.strip(), r"^\d+\.\d+\.\d+$")
            # `review-sensei config validate` / `config show [--explain]` are
            # documented inline in docs/installation.md.
            for arguments in (("config", "validate"), ("config", "show", "--explain")):
                with self.subTest(command=" ".join(arguments)):
                    result = self._run(directory, *arguments)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("local-ollama", result.stdout)

    def test_documented_doctor_command_reports_json(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self._write_local_review_route(directory)
            result = self._run(directory, "doctor", "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report.get("status"), "pass")
            self.assertIn("checks", report)
            self.assertTrue(
                any(check.get("name") == "package" for check in report["checks"])
            )
            ci_result = self._run(Path(temporary), "doctor", "--ci", "--json")
            self.assertEqual(ci_result.returncode, 2, ci_result.stderr)
            ci_report = json.loads(ci_result.stdout)
            self.assertEqual(ci_report.get("status"), "action")
            self.assertIn(
                ("automation-admission", "action"),
                {
                    (check.get("name"), check.get("status"))
                    for check in ci_report["checks"]
                },
            )

    def test_documented_plan_command_runs_on_a_bounded_diff(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self._write_local_review_route(directory)
            (directory / "pr.patch").write_text(
                "diff --git a/a.py b/a.py\n"
                "--- a/a.py\n"
                "+++ b/a.py\n"
                "@@ -0,0 +1,2 @@\n"
                "+print(1)\n"
                "+print(2)\n",
                encoding="utf-8",
                newline="\n",
            )
            result = self._run(
                directory,
                "plan",
                "--diff",
                "pr.patch",
                "--repository",
                "owner/repo",
                "--pull-request",
                "42",
                "--base-sha",
                "a" * 40,
                "--head-sha",
                "b" * 40,
                "--json",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            plan = json.loads(result.stdout)
            self.assertEqual(plan["identity"]["repository"], "owner/repo")

    def test_documented_prepare_diff_command_runs_in_a_repository(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            tracked = directory / "tracked.txt"

            def git(*arguments: str) -> None:
                subprocess.run(
                    ["git", *arguments], cwd=directory, check=True, capture_output=True
                )

            git("init", "-q", "-b", "main")
            git("config", "user.email", "docs@example.invalid")
            git("config", "user.name", "Documentation Check")
            tracked.write_text("base\n", encoding="utf-8")
            git("add", "tracked.txt")
            git("commit", "-q", "-m", "base")
            git("checkout", "-q", "-b", "feature")
            tracked.write_text("head\n", encoding="utf-8")
            git("add", "tracked.txt")
            git("commit", "-q", "-m", "head")
            git("checkout", "-q", "main")
            result = self._run(
                directory,
                "prepare-diff",
                "--repository",
                ".",
                "--base-ref",
                "main",
                "--head-ref",
                "feature",
                "--output",
                "pr.patch",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            patch = (directory / "pr.patch").read_text(encoding="utf-8")
            self.assertIn("diff --git", patch)
            self.assertIn("+head", patch)


class DocumentedV6SkillTests(unittest.TestCase):
    def test_each_review_skill_is_usable_as_an_independent_copy(self) -> None:
        pinned_upstream = re.compile(
            r"\Ahttps://github\.com/malsabbagh/review-sensei/blob/"
            r"[0-9a-f]{40}/[^?#]+(?:#[a-z0-9-]+)?\Z"
        )
        links_in_markdown = re.compile(r"\[[^]\r\n]+\]\(([^)\s]+)\)")
        for name in ("local-reviewsensei", "github-reviewsensei"):
            with self.subTest(skill=name), tempfile.TemporaryDirectory() as tmp:
                # No upstream docs, other skills, or editable config in this repo.
                skill = Path(tmp) / "customer-repo" / ".agents" / "skills" / name
                shutil.copytree(AGENT_SKILLS / name, skill)
                pinned_links = []
                for doc in sorted(skill.rglob("*.md")):
                    for link in links_in_markdown.findall(
                        doc.read_text(encoding="utf-8")
                    ):
                        with self.subTest(doc=str(doc.relative_to(skill)), link=link):
                            parsed = urlsplit(link)
                            if parsed.scheme or parsed.netloc:
                                if link != "https://github.com/apps/reviewsensei":
                                    self.assertRegex(link, pinned_upstream)
                                    pinned_links.append(link)
                                continue
                            target = (
                                (doc.parent / parsed.path).resolve()
                                if parsed.path
                                else doc
                            )
                            self.assertTrue(
                                target.is_relative_to(skill.resolve()),
                                f"link escapes the independently installed skill: {link}",
                            )
                            self.assertTrue(
                                target.is_file(), f"missing copied reference: {link}"
                            )
                self.assertTrue(pinned_links, "missing versioned upstream reference")
                if name == "github-reviewsensei":
                    self.assertTrue(
                        any(
                            link.endswith("/review-sensei-review-v6.yml")
                            for link in pinned_links
                        ),
                        "missing canonical caller reference",
                    )

    def test_installation_and_portable_skill_link_to_same_upstream_caller(self) -> None:
        resource = re.escape(CANONICAL_V6_CALLER.relative_to(ROOT).as_posix())
        reference = re.compile(
            rf"https://github\.com/malsabbagh/review-sensei/blob/[0-9a-f]{{40}}/{resource}"
        )
        links = [
            reference.findall(path.read_text(encoding="utf-8"))
            for path in (INSTALLATION, GITHUB_SETUP)
        ]
        self.assertEqual(len(links[0]), 1)
        self.assertEqual(links[1], links[0])

    def test_setup_examples_inspect_the_canonical_caller_without_mutating_it(self):
        examples = [
            shlex.split(line.strip())[1:]
            for block in _fenced_blocks(GITHUB_SETUP, "bash")
            for line in block.splitlines()
            if line.strip().startswith("review-sensei-github setup ")
        ]
        self.assertTrue(any("--check" in arguments for arguments in examples))
        self.assertTrue(any("--diff" in arguments for arguments in examples))
        # The production examples select stable, but inspection must not
        # migrate a source-channel caller or change the V6 contract version.
        bare = CANONICAL_V6_CALLER.read_bytes()
        ref = b"review-sensei-v6.yml@v6\n"
        self.assertEqual(bare.count(ref), 1)
        stable = bare.replace(ref, b"review-sensei-v6.yml@v6-stable\n")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / ".github" / "workflows" / "review-sensei-review.yml"
            path.parent.mkdir(parents=True)
            for channel, original in (("v6", bare), ("v6-stable", stable)):
                path.write_bytes(original)
                for arguments in examples:
                    with self.subTest(channel=channel, arguments=arguments):
                        self.assertNotIn("--write", arguments)
                        self.assertNotIn("--migrate", arguments)
                        self.assertEqual(arguments.count("--public-workflow-tag"), 1)
                        tag = arguments.index("--public-workflow-tag") + 1
                        self.assertEqual(arguments[tag], "v6-stable")
                        result = subprocess.run(
                            [sys.executable, "-m", "review_sensei_github", *arguments],
                            cwd=directory,
                            env=_documented_command_environment(),
                            capture_output=True,
                            text=True,
                            timeout=120,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        if "--check" in arguments:
                            report = json.loads(result.stdout)
                            self.assertTrue(report["is_current"])
                            self.assertEqual(report["contract_version"], "v6")
                        if "--diff" in arguments:
                            self.assertEqual(result.stdout, "")
                        self.assertEqual(path.read_bytes(), original)

    def test_comment_examples_route_to_current_v6_operations(self):
        from review_sensei_github.trigger import (
            issue_comment_requests_full_review,
            issue_comment_requests_remaining,
            issue_comment_requests_rescan,
            resolve_issue_comment,
        )
        from review_sensei_github.v6_reassessment_target import V6ReassessmentTarget

        from review_sensei.disposition import parse_maintainer_command

        actor = "example-maintainer"
        head = "0123456789abcdef0123456789abcdef01234567"
        pull = {
            "number": 42,
            "head": {"sha": head, "ref": "feature"},
            "base": {"sha": "a" * 40, "ref": "main"},
        }
        examples = re.findall(
            r"`(@reviewsensei [^`\n]+)`", GITHUB_COMMANDS.read_text(encoding="utf-8")
        )
        expected_operations = {
            "@reviewsensei review": ("review", "review"),
            f"@reviewsensei review commit {head}": ("review", "review"),
            "@reviewsensei review status": ("command", "status"),
            "@reviewsensei verify": ("command", "verify"),
            f"@reviewsensei rescan commit {head}": ("review", "rescan"),
            f"@reviewsensei review remaining commit {head}": ("review", "remaining"),
            "@reviewsensei review pause": ("command", "pause"),
            "@reviewsensei review continue": ("command", "continue"),
            "@reviewsensei override RS-ABC123 acceptable risk": (
                "command",
                "accept-risk",
            ),
        }
        analysis_predicates = {
            "review": (True, False, False),
            "rescan": (True, True, False),
            "remaining": (False, False, True),
        }
        self.assertEqual(set(examples), set(expected_operations))
        for comment, (operation, action) in expected_operations.items():
            with self.subTest(comment=comment):
                route = resolve_issue_comment(comment, pull)
                self.assertEqual((route.operation, route.head_sha), (operation, head))
                self.assertEqual(
                    (
                        issue_comment_requests_full_review(comment),
                        issue_comment_requests_rescan(comment),
                        issue_comment_requests_remaining(comment),
                    ),
                    analysis_predicates.get(action, (False, False, False)),
                )
                if operation == "review":
                    moved = {**pull, "head": {**pull["head"], "sha": "b" * 40}}
                    if " commit " in comment:
                        with self.assertRaisesRegex(ValueError, "does not match"):
                            resolve_issue_comment(comment, moved)
                    else:
                        moved_route = resolve_issue_comment(comment, moved)
                        self.assertEqual(
                            (moved_route.operation, moved_route.head_sha),
                            ("review", "b" * 40),
                        )
                else:
                    parsed = parse_maintainer_command(
                        comment, actor=actor, head_sha=head
                    )
                    self.assertIsNotNone(parsed)
                    assert parsed is not None
                    self.assertEqual((parsed.action, parsed.head_sha), (action, head))
        cases = [
            block
            for block in _fenced_blocks(GITHUB_COMMANDS, "text")
            if block.startswith("@reviewsensei reassess finding ")
        ]
        self.assertEqual(len(cases), 1)
        parsed_target = V6ReassessmentTarget.parse(cases[0])
        self.assertIsNotNone(parsed_target)
        assert parsed_target is not None
        target, evidence = parsed_target
        self.assertEqual(target.head_sha, head)
        self.assertTrue(evidence.strip())

    def test_frontmatter_name_matches_folder_and_no_disable_model_invocation(
        self,
    ) -> None:
        import yaml

        for name in ("local-reviewsensei", "github-reviewsensei"):
            with self.subTest(skill=name):
                raw = (AGENT_SKILLS / name / "SKILL.md").read_text(encoding="utf-8")
                self.assertTrue(raw.startswith("---\n"))
                _, fm_text, _ = raw.split("---\n", 2)
                fm = yaml.safe_load(fm_text)
                self.assertEqual(fm["name"], name)
                self.assertIsInstance(fm["description"], str)
                self.assertLess(len(fm["description"]), 1024)
                self.assertNotIn("disable-model-invocation", fm)

    def test_local_skill_isolated_two_file_three_hunk_review_only_and_partial(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "unrelated-project"
            home = base / "clean-home"
            work = base / "work"
            project.mkdir()
            home.mkdir()
            work.mkdir()
            # Copy ONLY local-reviewsensei into the unrelated project.
            skill = project / ".agents" / "skills" / "local-reviewsensei"
            shutil.copytree(AGENT_SKILLS / "local-reviewsensei", skill)
            self.assertEqual(
                [p.name for p in (project / ".agents" / "skills").iterdir()],
                ["local-reviewsensei"],
            )

            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(home),
                "GIT_CONFIG_NOSYSTEM": "1",
            }
            if os.environ.get("REVIEWSENSEI_REQUIRE_INSTALLED") != "1":
                env["PYTHONPATH"] = str(ROOT / "src")

            def run_git(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    ["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", *args],
                    cwd=project,
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                )

            def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-m", "review_sensei", *args],
                    cwd=project,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )

            run_git("init", "-q", "-b", "main")
            run_git("config", "user.name", "Test User")
            run_git("config", "user.email", "test@example.invalid")
            (project / "calc.py").write_text(
                "def total(items):\n"
                "    result = 0\n"
                "    for item in items:\n"
                "        result += item\n"
                "    return result\n\n\n"
                "def unused():\n"
                "    pass\n\n\n"
                "def count(items):\n"
                "    return len(items)\n",
                encoding="utf-8",
                newline="\n",
            )
            (project / "limits.py").write_text(
                "LIMIT = 10\n", encoding="utf-8", newline="\n"
            )
            run_git("add", "calc.py", "limits.py")
            run_git("commit", "-q", "-m", "base")

            # Stage a two-file, three-hunk change.
            (project / "calc.py").write_text(
                "def total(items):\n"
                "    result = 1\n"
                "    for item in items:\n"
                "        result += item\n"
                "    return result\n\n\n"
                "def unused():\n"
                "    pass\n\n\n"
                "def count(items):\n"
                "    return len(items) - 1\n",
                encoding="utf-8",
                newline="\n",
            )
            (project / "limits.py").write_text(
                "LIMIT = 11\n", encoding="utf-8", newline="\n"
            )
            run_git("add", "calc.py", "limits.py")
            # Add an independent unstaged edit to limits.py.
            (project / "limits.py").write_text(
                "LIMIT = 12\n", encoding="utf-8", newline="\n"
            )

            def snapshot_repo() -> tuple[dict[str, bytes], str, str]:
                files = {
                    p.relative_to(project).as_posix(): p.read_bytes()
                    for p in sorted(project.rglob("*"))
                    if p.is_file() and ".git" not in p.parts
                }
                index_state = run_git("ls-files", "--stage").stdout
                refs_state = run_git("show-ref").stdout
                return files, index_state, refs_state

            before = snapshot_repo()

            staged_patch = work / "staged.patch"
            staged_patch.write_text(
                run_git(
                    "diff",
                    "--cached",
                    "--no-color",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                ).stdout,
                encoding="utf-8",
                newline="\n",
            )
            unstaged_patch = work / "unstaged.patch"
            unstaged_patch.write_text(
                run_git(
                    "diff",
                    "--no-color",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                ).stdout,
                encoding="utf-8",
                newline="\n",
            )

            # Positive: exact 2-file, 3-hunk staged inventory and independent unstaged inventory.
            inv_staged = run_cli(
                "plan", "--diff", str(staged_patch), "--json", "--diff-inventory-only"
            )
            self.assertEqual(inv_staged.returncode, 0, inv_staged.stderr)
            staged_inv_doc = json.loads(inv_staged.stdout)
            self.assertEqual(staged_inv_doc["paths"], ["calc.py", "limits.py"])
            self.assertEqual(len(staged_inv_doc["hunks"]), 3)

            inv_unstaged = run_cli(
                "plan", "--diff", str(unstaged_patch), "--json", "--diff-inventory-only"
            )
            self.assertEqual(inv_unstaged.returncode, 0, inv_unstaged.stderr)
            unstaged_inv_doc = json.loads(inv_unstaged.stdout)
            self.assertEqual(unstaged_inv_doc["paths"], ["limits.py"])
            self.assertEqual(len(unstaged_inv_doc["hunks"]), 1)

            # Review-only fixture run on staged diff -> exit 1, zero repo mutations.
            review_out = work / "review.json"
            outcome_out = work / "outcome.json"
            rev = run_cli(
                "--diff",
                str(staged_patch),
                "--config",
                str(skill / "assets" / "config.yml"),
                "--provider",
                "fixture",
                "--model",
                "fixture-v1",
                "--fixture-response",
                str(skill / "assets" / "fixture-findings.json"),
                "--format",
                "json",
                "--output",
                str(review_out),
                "--outcome",
                str(outcome_out),
                "--no-learning-proposals",
            )
            self.assertEqual(rev.returncode, 1, rev.stderr)
            rev_doc = json.loads(review_out.read_text(encoding="utf-8"))
            out_doc = json.loads(outcome_out.read_text(encoding="utf-8"))
            self.assertEqual(rev_doc["review_status"], "complete")
            self.assertTrue(rev_doc["coverage"]["fully_reviewed"])
            self.assertEqual(
                rev_doc["coverage"]["enumerated_paths"], staged_inv_doc["paths"]
            )
            self.assertEqual(out_doc["status"], "reviewed")
            self.assertEqual(out_doc["provider_calls"], 1)
            self.assertEqual(snapshot_repo(), before)

            # Repeat on same scope produces identical result without touching repo.
            rev2 = run_cli(
                "--diff",
                str(staged_patch),
                "--config",
                str(skill / "assets" / "config.yml"),
                "--provider",
                "fixture",
                "--model",
                "fixture-v1",
                "--fixture-response",
                str(skill / "assets" / "fixture-findings.json"),
                "--format",
                "json",
                "--output",
                str(work / "review2.json"),
                "--outcome",
                str(work / "outcome2.json"),
                "--no-learning-proposals",
            )
            self.assertEqual(rev2.returncode, 1, rev2.stderr)
            self.assertEqual(snapshot_repo(), before)

            # Refusal: unsupported binary diff rejected by inventory, partial result retained by review.
            bin_patch = work / "with-binary.patch"
            bin_patch.write_text(
                staged_patch.read_text(encoding="utf-8")
                + "diff --git a/logo.png b/logo.png\n"
                "new file mode 100644\n"
                "index 0000000..2b379ce\n"
                "Binary files /dev/null and b/logo.png differ\n",
                encoding="utf-8",
                newline="\n",
            )
            inv_bin = run_cli(
                "plan", "--diff", str(bin_patch), "--json", "--diff-inventory-only"
            )
            self.assertEqual(inv_bin.returncode, 2)
            self.assertEqual(inv_bin.stdout, "")
            self.assertIn("binary", inv_bin.stderr)

            partial_rev = run_cli(
                "--diff",
                str(bin_patch),
                "--config",
                str(skill / "assets" / "config.yml"),
                "--provider",
                "fixture",
                "--model",
                "fixture-v1",
                "--fixture-response",
                str(skill / "assets" / "fixture-findings.json"),
                "--format",
                "json",
                "--output",
                str(work / "partial-review.json"),
                "--outcome",
                str(work / "partial-outcome.json"),
                "--no-learning-proposals",
            )
            self.assertEqual(partial_rev.returncode, 2, partial_rev.stderr)
            partial_doc = json.loads(
                (work / "partial-review.json").read_text(encoding="utf-8")
            )
            partial_out = json.loads(
                (work / "partial-outcome.json").read_text(encoding="utf-8")
            )
            self.assertEqual(partial_doc["review_status"], "partial")
            self.assertFalse(partial_doc["coverage"]["fully_reviewed"])
            self.assertEqual(partial_out["diagnostic"], "partial_coverage")
            self.assertEqual(len(partial_doc["comments"]), 2)
            self.assertEqual(snapshot_repo(), before)

    def test_github_skill_isolated_read_only_triage_and_stale_head_invalidation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "unrelated-project"
            home = base / "clean-home"
            project.mkdir()
            home.mkdir()
            # Copy ONLY github-reviewsensei (no local or migrate skill).
            skill = project / ".agents" / "skills" / "github-reviewsensei"
            shutil.copytree(AGENT_SKILLS / "github-reviewsensei", skill)
            self.assertEqual(
                [p.name for p in (project / ".agents" / "skills").iterdir()],
                ["github-reviewsensei"],
            )

            examples_doc = skill / "references" / "examples.md"
            blocks = list(_fenced_blocks(examples_doc, "bash"))
            self.assertTrue(blocks, "expected bash triage snippet in examples.md")
            triage_snippet = blocks[0]

            before = {
                p.relative_to(project).as_posix(): p.read_bytes()
                for p in sorted(project.rglob("*"))
                if p.is_file()
            }
            env = {"PATH": os.environ.get("PATH", ""), "HOME": str(home)}

            cases = {
                "pr-blocked-defect.json": (
                    "failure",
                    False,
                    [],
                    ["RS-ABC123"],
                    [],
                    "report_blocking_findings",
                ),
                "pr-missing-coverage.json": (
                    "action_required",
                    False,
                    [],
                    [],
                    ["src/parser.py"],
                    "review_remaining_if_authorized",
                ),
                "pr-active-writer.json": (
                    "missing",
                    False,
                    [9001],
                    [],
                    [],
                    "wait_active_run",
                ),
                "pr-stale-approval.json": (
                    "missing",
                    False,
                    [],
                    [],
                    [],
                    "invalidate_stale_approval",
                ),
                "pr-lost-response.json": (
                    "missing",
                    False,
                    [],
                    [],
                    [],
                    "reconcile_readback",
                ),
                "pr-wrong-app.json": (
                    "missing",
                    False,
                    [],
                    [],
                    [],
                    "reject_non_authoritative_app",
                ),
                "pr-head-change.json": (
                    "missing",
                    False,
                    [],
                    [],
                    [],
                    "refresh_evidence",
                ),
                "pr-unresolved-decision.json": (
                    "action_required",
                    False,
                    [],
                    [],
                    [],
                    "await_human_decision",
                ),
                "pr-retained-publication.json": (
                    "missing",
                    False,
                    [],
                    [],
                    [],
                    "rerun_job",
                ),
                "pr-incompatible-caller.json": (
                    "action_required",
                    False,
                    [],
                    [],
                    ["src/engine.py"],
                    "stop_incompatible_caller",
                ),
            }
            # Recording fake `gh` proves triage never invokes any GitHub write.
            fake_bin = base / "fake-bin"
            fake_bin.mkdir()
            write_log = base / "gh-calls.log"
            fake_gh = fake_bin / "gh"
            fake_gh.write_text(
                f'#!/bin/sh\necho "$*" >> "{write_log}"\nexit 99\n',
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)
            triage_env = {
                **env,
                "PATH": str(fake_bin) + os.pathsep + env["PATH"],
            }

            triage_argv = shlex.split(triage_snippet)
            self.assertEqual(triage_argv[0], "python3")
            triage_argv[0] = sys.executable

            for filename, (
                exp_check,
                exp_approval,
                exp_active,
                exp_blocking,
                exp_pending,
                exp_next_action,
            ) in cases.items():
                with self.subTest(fixture=filename):
                    argv = [
                        part.replace("pr-blocked-defect.json", filename)
                        for part in triage_argv
                    ]
                    proc = subprocess.run(
                        argv,
                        cwd=project,
                        env=triage_env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    out = json.loads(proc.stdout)
                    self.assertEqual(out["exact_head_check"], exp_check)
                    self.assertEqual(out["exact_head_approval"], exp_approval)
                    self.assertEqual(out["active_runs"], exp_active)
                    self.assertEqual(out["open_blocking"], exp_blocking)
                    self.assertEqual(out["pending_text_files"], exp_pending)
                    self.assertEqual(out["next_safe_action"], exp_next_action)
                    if filename == "pr-stale-approval.json":
                        self.assertTrue(out["stale_approval"])
                    if filename == "pr-lost-response.json":
                        self.assertEqual(
                            out["hold"], "ambiguous_write_outcome:result_persistence"
                        )
                    if filename == "pr-wrong-app.json":
                        self.assertEqual(out["non_authoritative_checks"], ["other-app"])
                    if filename == "pr-head-change.json":
                        self.assertTrue(out["head_changed"])
                    if filename == "pr-unresolved-decision.json":
                        self.assertEqual(out["pending_decisions"], ["RS-DEC01"])
                    if filename == "pr-retained-publication.json":
                        self.assertEqual(
                            out["retained_checkpoint"]["original_run_id"], 8010
                        )
                        self.assertNotEqual(out["next_safe_action"], "rescan")
                    if filename == "pr-incompatible-caller.json":
                        self.assertEqual(
                            out["unsupported_operation"], "review remaining"
                        )

            # Mixed authoritative + non-authoritative checks on the same head must be surfaced.
            mixed = json.loads(
                (skill / "assets" / "pr-wrong-app.json").read_text(encoding="utf-8")
            )
            mixed_head = mixed["pull_request"]["head"]["sha"]
            mixed["check_runs"].append(
                {
                    "id": 5999,
                    "name": "ReviewSensei",
                    "head_sha": mixed_head,
                    "status": "completed",
                    "conclusion": "success",
                    "title": "No required fixes",
                    "app_slug": "reviewsensei",
                }
            )
            mixed_path = base / "pr-mixed-app.json"
            mixed_path.write_text(json.dumps(mixed), encoding="utf-8")
            mixed_argv = [
                part.replace(
                    ".agents/skills/github-reviewsensei/assets/pr-blocked-defect.json",
                    str(mixed_path),
                )
                for part in triage_argv
            ]
            mixed_proc = subprocess.run(
                mixed_argv,
                cwd=project,
                env=triage_env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(mixed_proc.returncode, 0, mixed_proc.stderr)
            mixed_out = json.loads(mixed_proc.stdout)
            self.assertEqual(mixed_out["exact_head_check"], "success")
            self.assertEqual(mixed_out["non_authoritative_checks"], ["other-app"])
            self.assertEqual(
                mixed_out["next_safe_action"], "reconcile_non_authoritative_app"
            )

            self.assertFalse(
                write_log.exists(),
                "read-only triage must never invoke gh or perform writes",
            )
            after = {
                p.relative_to(project).as_posix(): p.read_bytes()
                for p in sorted(project.rglob("*"))
                if p.is_file()
            }
            self.assertEqual(after, before)

    def test_github_skill_authorized_recovery_single_bounded_action_with_fake(
        self,
    ) -> None:
        assets = AGENT_SKILLS / "github-reviewsensei" / "assets"

        def simulate_recovery(
            rec: dict[str, object], *, expected_head: str, authorized: bool
        ) -> tuple[list[tuple[str, str]], dict[str, object] | None]:
            writes: list[tuple[str, str]] = []
            if not authorized:
                return writes, None
            pr = rec["pull_request"]
            assert isinstance(pr, dict)
            head = pr["head"]["sha"]
            if head != expected_head or (
                rec.get("initial_head_sha") and rec.get("initial_head_sha") != head
            ):
                return writes, None
            active = [
                r
                for r in rec.get("workflow_runs", [])  # type: ignore[union-attr]
                if r["status"] in ("queued", "in_progress")
            ]
            if active:
                return writes, None
            if rec.get("hold") == "ambiguous_write_outcome:result_persistence":
                return writes, None
            caller = rec.get("caller", {})
            assert isinstance(caller, dict)
            requested_op = rec.get("requested_operation")
            supported_ops = caller.get("supported_operations")
            if (
                requested_op
                and isinstance(supported_ops, list)
                and requested_op not in supported_ops
            ):
                return writes, None
            checkpoint = rec.get("retained_checkpoint")
            if (
                isinstance(checkpoint, dict)
                and checkpoint.get("complete")
                and checkpoint.get("delivery_status") == "throttled"
            ):
                run_id = str(checkpoint["original_run_id"])
                writes.append(("rerun_job", run_id))
                return writes, {
                    "action": "rerun_job",
                    "run_id": run_id,
                    "head_sha": head,
                }
            if rec.get("pending_text_files"):
                cmd = f"@reviewsensei review remaining commit {head}"
                writes.append(("post_comment", cmd))
                return writes, {
                    "action": "post_comment",
                    "command": cmd,
                    "head_sha": head,
                }
            return writes, None

        for blocked_fixture in (
            "pr-active-writer.json",
            "pr-head-change.json",
            "pr-incompatible-caller.json",
            "pr-lost-response.json",
        ):
            rec = json.loads((assets / blocked_fixture).read_text(encoding="utf-8"))
            writes, receipt = simulate_recovery(
                rec,
                expected_head=rec["pull_request"]["head"]["sha"],
                authorized=True,
            )
            with self.subTest(blocked=blocked_fixture):
                self.assertEqual(writes, [])
                self.assertIsNone(receipt)

        # Retained publication uses exactly ONE rerun_job (never rescan) + readback.
        retained = json.loads(
            (assets / "pr-retained-publication.json").read_text(encoding="utf-8")
        )
        writes, receipt = simulate_recovery(
            retained,
            expected_head=retained["pull_request"]["head"]["sha"],
            authorized=True,
        )
        self.assertEqual(writes, [("rerun_job", "8010")])
        self.assertEqual(
            receipt,
            {
                "action": "rerun_job",
                "run_id": "8010",
                "head_sha": retained["pull_request"]["head"]["sha"],
            },
        )

        # Missing coverage posts exactly ONE bounded review remaining command + readback.
        missing = json.loads(
            (assets / "pr-missing-coverage.json").read_text(encoding="utf-8")
        )
        head = missing["pull_request"]["head"]["sha"]
        writes, receipt = simulate_recovery(
            missing, expected_head=head, authorized=True
        )
        self.assertEqual(
            writes, [("post_comment", f"@reviewsensei review remaining commit {head}")]
        )
        self.assertEqual(receipt["head_sha"], head)  # type: ignore[index]

    @unittest.skipUnless(
        os.name == "posix" and shutil.which("sh"),
        "POSIX /bin/sh scripts are verified on Linux/macOS",
    )
    def test_committed_skill_examples_do_not_fetch_offline(self) -> None:
        """Test both published blocks, including a shell without errexit."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            shim = root / "review-sensei"
            shim.write_text(
                f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -m review_sensei "$@"\n',
                encoding="utf-8",
            )
            shim.chmod(0o700)
            env = {
                "PATH": str(root) + os.pathsep + os.environ["PATH"],
                "HOME": str(root),
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_ALLOW_PROTOCOL": "file",
                "GIT_TERMINAL_PROMPT": "0",
            }
            if os.environ.get("REVIEWSENSEI_REQUIRE_INSTALLED") != "1":
                env["PYTHONPATH"] = str(ROOT / "src")

            def git(path: Path, *args: str) -> str:
                return subprocess.run(
                    ["git", *args],
                    cwd=path,
                    env=env,
                    text=True,
                    capture_output=True,
                    check=True,
                    timeout=30,
                ).stdout

            source = root / "source"
            source.mkdir()
            git(source, "init", "-q", "-b", "main")
            git(source, "config", "user.name", "Test User")
            git(source, "config", "user.email", "test@example.invalid")
            for branch in ("main", "feature"):
                if branch == "feature":
                    git(source, "checkout", "-qb", branch)
                (source / "one.py").write_text(
                    f'VALUE = "{branch}"\n', encoding="utf-8"
                )
                git(source, "add", "one.py")
                git(source, "commit", "-qm", branch)
            git(source, "checkout", "-q", "main")
            # The local file transport must really omit the feature blob.
            git(source, "config", "uploadpack.allowFilter", "true")
            feature_blob = git(source, "rev-parse", "feature:one.py").strip()

            for doc in (LOCAL_SKILL, LOCAL_SKILL_EXAMPLES):
                snippet = next(
                    b for b in _fenced_blocks(doc, "bash") if "prepare-diff" in b
                )
                snippet = snippet.replace('base_ref="origin/main"', 'base_ref="main"')
                snippet = snippet.replace('head_ref="HEAD"', 'head_ref="feature"')
                for shell in ("-c", "-euc"):
                    for case in ("full", "missing-head", "shallow", "partial"):
                        with self.subTest(doc=doc.name, shell=shell, case=case):
                            work = Path(tempfile.mkdtemp(dir=root))
                            project = work / "project"
                            options = {
                                "shallow": ["--depth=1", "--no-single-branch"],
                                "partial": ["--filter=blob:none"],
                            }.get(case, [])
                            git(
                                work,
                                "clone",
                                "-q",
                                *options,
                                source.as_uri(),
                                str(project),
                            )
                            if case != "missing-head":
                                git(project, "branch", "feature", "origin/feature")
                            else:
                                self.assertEqual(
                                    git(
                                        project, "branch", "--list", "main", "feature"
                                    ).strip(),
                                    "* main",
                                )
                            trace = work / "trace"

                            def snapshot():
                                if case == "partial":
                                    missing = git(
                                        project,
                                        "rev-list",
                                        "--objects",
                                        "--missing=print",
                                        "main..feature",
                                    )
                                    self.assertIn(
                                        f"?{feature_blob}", missing.splitlines()
                                    )
                                return (
                                    git(project, "show-ref"),
                                    git(
                                        project, "rev-parse", "--is-shallow-repository"
                                    ),
                                    git(project, "ls-files", "--stage"),
                                    (project / "one.py").read_bytes(),
                                )

                            before = snapshot()
                            run = subprocess.run(
                                ["/bin/sh", shell, snippet],
                                cwd=project,
                                env={
                                    **env,
                                    "work": str(work),
                                    "TMPDIR": str(work),
                                    "GIT_TRACE": str(trace),
                                },
                                text=True,
                                capture_output=True,
                                timeout=30,
                            )
                            self.assertNotIn(
                                "built-in: git fetch", trace.read_text(encoding="utf-8")
                            )
                            self.assertEqual(before, snapshot())
                            self.assertEqual(
                                run.returncode == 0, case == "full", run.stderr
                            )
                            patches = list(work.rglob("pr.patch"))
                            if case == "full":
                                self.assertEqual(len(patches), 1)
                                self.assertIn(
                                    '+VALUE = "feature"',
                                    patches[0].read_text(encoding="utf-8"),
                                )
                            else:
                                self.assertFalse(patches)

    @unittest.skipUnless(
        os.name == "posix" and shutil.which("sh"),
        "POSIX /bin/sh scripts are verified on Linux/macOS",
    )
    def test_local_skill_scope_examples_preserve_patch_digest_and_repair_contrast(
        self,
    ) -> None:
        blocks = list(_fenced_blocks(LOCAL_SKILL, "bash"))
        # Verify SKILL.md creates `work` before scope selection and uses `$patch` consistently.
        skill_text = LOCAL_SKILL.read_text(encoding="utf-8")
        self.assertIn("work=$(mktemp -d)", skill_text)
        self.assertIn('plan --diff "$patch" --json --diff-inventory-only', skill_text)
        self.assertIn('plan --diff "$patch" --json', skill_text)
        self.assertIn('review-sensei --diff "$patch"', skill_text)
        self.assertNotIn('plan --diff "$work/pr.patch"', skill_text)
        self.assertNotIn('review-sensei --diff "$work/pr.patch"', skill_text)

        committed_block = next(b for b in blocks if "prepare-diff" in b)
        staged_block = next(b for b in blocks if 'patch="$work/staged.patch"' in b)
        unstaged_block = next(b for b in blocks if 'patch="$work/unstaged.patch"' in b)
        supplied_block = next(b for b in blocks if 'patch="$SUPPLIED_PATCH"' in b)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "repo"
            home = base / "home"
            work = base / "work"
            project.mkdir()
            home.mkdir()
            work.mkdir()
            skill = project / ".agents" / "skills" / "local-reviewsensei"
            shutil.copytree(AGENT_SKILLS / "local-reviewsensei", skill)

            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(home),
                "GIT_CONFIG_NOSYSTEM": "1",
            }
            if os.environ.get("REVIEWSENSEI_REQUIRE_INSTALLED") != "1":
                env["PYTHONPATH"] = str(ROOT / "src")

            def git(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    ["git", *args],
                    cwd=project,
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                )

            def cli(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-m", "review_sensei", *args],
                    cwd=project,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )

            def sh_with_cli(body: str, extra_env: dict[str, str] | None = None):
                # Route `review-sensei` to sys.executable -m review_sensei in PATH.
                shim_dir = base / "shim"
                shim_dir.mkdir(exist_ok=True)
                shim = shim_dir / "review-sensei"
                shim.write_text(
                    f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -m review_sensei "$@"\n',
                    encoding="utf-8",
                )
                shim.chmod(0o755)
                run_env = {
                    **env,
                    "PATH": str(shim_dir) + os.pathsep + env["PATH"],
                }
                if extra_env:
                    run_env.update(extra_env)
                return subprocess.run(
                    ["/bin/sh", "-euc", body],
                    cwd=project,
                    env=run_env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )

            git("init", "-q", "-b", "main")
            git("config", "user.name", "Test User")
            git("config", "user.email", "test@example.invalid")
            (project / "committed_only.py").write_text("VALUE = 0\n", encoding="utf-8")
            (project / "distractor.py").write_text("DISTRACTOR = 1\n", encoding="utf-8")
            (project / "calc.py").write_text(
                "def total(items):\n"
                "    result = 0\n"
                "    for item in items:\n"
                "        result += item\n"
                "    return result\n\n\n"
                "def unused():\n"
                "    pass\n\n\n"
                "def count(items):\n"
                "    return len(items)\n",
                encoding="utf-8",
            )
            (project / "limits.py").write_text("LIMIT = 10\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-q", "-m", "base")

            # Committed branch change (distinct from staged, unstaged, untracked).
            git("checkout", "-q", "-b", "feature")
            (project / "committed_only.py").write_text("VALUE = 1\n", encoding="utf-8")
            git("add", "committed_only.py")
            git("commit", "-q", "-m", "feature commit")

            # Staged two-file, three-hunk change.
            (project / "calc.py").write_text(
                "def total(items):\n"
                "    result = 1\n"
                "    for item in items:\n"
                "        result += item\n"
                "    return result\n\n\n"
                "def unused():\n"
                "    pass\n\n\n"
                "def count(items):\n"
                "    return len(items) - 1\n",
                encoding="utf-8",
            )
            (project / "limits.py").write_text("LIMIT = 11\n", encoding="utf-8")
            git("add", "calc.py", "limits.py")

            # Independent unstaged change + untracked distractor file.
            (project / "distractor.py").write_text("DISTRACTOR = 2\n", encoding="utf-8")
            (project / "untracked_note.txt").write_text(
                "do not include automatically\n", encoding="utf-8"
            )

            def snapshot():
                files = {
                    p.relative_to(project).as_posix(): p.read_bytes()
                    for p in sorted(project.rglob("*"))
                    if p.is_file() and ".git" not in p.parts
                }
                return files, git("ls-files", "--stage").stdout, git("show-ref").stdout

            before = snapshot()

            # 1. Missing local ref stops BEFORE prepare-diff (offline guard).
            missing_ref_script = f'work="{work}"\n' + committed_block.replace(
                'base_ref="origin/main"', 'base_ref="missing/ref"'
            )
            missing_res = sh_with_cli(missing_ref_script)
            self.assertNotEqual(missing_res.returncode, 0)
            self.assertFalse((work / "pr.patch").exists())

            # 2. Committed scope captures ONLY committed_only.py.
            committed_script = (
                f'work="{work}"\n'
                + committed_block.replace('base_ref="origin/main"', 'base_ref="main"')
                + '\nreview-sensei plan --diff "$patch" --json --diff-inventory-only > "$work/pr-inv.json"\n'
            )
            res = sh_with_cli(committed_script)
            self.assertEqual(res.returncode, 0, res.stderr)
            pr_inv = json.loads((work / "pr-inv.json").read_text(encoding="utf-8"))
            self.assertEqual(pr_inv["paths"], ["committed_only.py"])

            # 3. Staged scope captures calc.py (2 hunks) + limits.py (1 hunk) and keeps digest identical.
            staged_script = (
                f'work="{work}"\n'
                + staged_block
                + '\nreview-sensei plan --diff "$patch" --json --diff-inventory-only > "$work/staged-inv.json"\n'
                + f'review-sensei --diff "$patch" --config "{skill}/assets/config.yml" '
                + f'--provider fixture --model fixture-v1 --fixture-response "{skill}/assets/fixture-findings.json" '
                + '--format json --output "$work/staged-review.json" --outcome "$work/staged-outcome.json" --no-learning-proposals\n'
            )
            staged_digest_before = None
            res = sh_with_cli(staged_script)
            self.assertEqual(res.returncode, 1, res.stderr)
            staged_digest_before = hashlib.sha256(
                (work / "staged.patch").read_bytes()
            ).hexdigest()
            staged_inv = json.loads(
                (work / "staged-inv.json").read_text(encoding="utf-8")
            )
            self.assertEqual(staged_inv["paths"], ["calc.py", "limits.py"])
            self.assertEqual(len(staged_inv["hunks"]), 3)
            staged_rev = json.loads(
                (work / "staged-review.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                staged_rev["coverage"]["enumerated_paths"], ["calc.py", "limits.py"]
            )
            self.assertEqual(
                hashlib.sha256((work / "staged.patch").read_bytes()).hexdigest(),
                staged_digest_before,
            )

            # 4. Unstaged scope captures ONLY distractor.py and omits untracked_note.txt.
            unstaged_script = (
                f'work="{work}"\n'
                + unstaged_block
                + '\ngit ls-files --others --exclude-standard > "$work/untracked.txt"\n'
                + 'review-sensei plan --diff "$patch" --json --diff-inventory-only > "$work/unstaged-inv.json"\n'
            )
            res = sh_with_cli(unstaged_script)
            self.assertEqual(res.returncode, 0, res.stderr)
            unstaged_inv = json.loads(
                (work / "unstaged-inv.json").read_text(encoding="utf-8")
            )
            self.assertEqual(unstaged_inv["paths"], ["distractor.py"])
            self.assertIn(
                "untracked_note.txt",
                (work / "untracked.txt").read_text(encoding="utf-8"),
            )

            # 5. Supplied patch scope inspects external patch as data.
            supplied = base / "external.patch"
            supplied.write_text(
                "diff --git a/ext.py b/ext.py\n"
                "index 1111111..2222222 100644\n"
                "--- a/ext.py\n"
                "+++ b/ext.py\n"
                "@@ -1 +1 @@\n"
                "-old = 1\n"
                "+new = 2\n",
                encoding="utf-8",
            )
            supplied_digest = hashlib.sha256(supplied.read_bytes()).hexdigest()
            supplied_script = (
                f'work="{work}"\n'
                + supplied_block
                + '\nreview-sensei plan --diff "$patch" --json --diff-inventory-only > "$work/supplied-inv.json"\n'
            )
            res = sh_with_cli(
                supplied_script, extra_env={"SUPPLIED_PATCH": str(supplied)}
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(
                json.loads((work / "supplied-inv.json").read_text(encoding="utf-8"))[
                    "paths"
                ],
                ["ext.py"],
            )
            self.assertEqual(
                hashlib.sha256(supplied.read_bytes()).hexdigest(), supplied_digest
            )

            # 6. Empty diff refused (exit 2).
            empty_patch = work / "empty.patch"
            empty_patch.write_text("", encoding="utf-8")
            empty_res = cli(
                "plan", "--diff", str(empty_patch), "--json", "--diff-inventory-only"
            )
            self.assertEqual(empty_res.returncode, 2)

            # Review-only guarantee: worktree, index, refs, and untracked files untouched.
            self.assertEqual(snapshot(), before)

            # 7. Separate explicit repair + fresh reassessment into new output path -> exit 0.
            repaired_calc = (
                (project / "calc.py")
                .read_text(encoding="utf-8")
                .replace("result = 1", "result = 0")
            )
            (project / "calc.py").write_text(repaired_calc, encoding="utf-8")
            git("add", "calc.py")
            repaired_patch = work / "repaired.patch"
            repaired_patch.write_text(
                git(
                    "diff",
                    "--cached",
                    "--no-color",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                ).stdout,
                encoding="utf-8",
            )
            reassess = cli(
                "--diff",
                str(repaired_patch),
                "--config",
                str(skill / "assets" / "config.yml"),
                "--provider",
                "fixture",
                "--model",
                "fixture-v1",
                "--fixture-response",
                str(skill / "assets" / "fixture-clean.json"),
                "--format",
                "json",
                "--output",
                str(work / "repaired-review.json"),
                "--outcome",
                str(work / "repaired-outcome.json"),
                "--no-learning-proposals",
            )
            self.assertEqual(reassess.returncode, 0, reassess.stderr)
            reassess_out = json.loads(
                (work / "repaired-outcome.json").read_text(encoding="utf-8")
            )
            self.assertEqual(reassess_out["status"], "reviewed")

    @unittest.skipUnless(
        os.name == "posix" and shutil.which("sh"),
        "POSIX /bin/sh scripts are verified on Linux/macOS",
    )
    def test_plain_sh_install_update_remove_scripts_for_both_skills(self) -> None:
        for name, install_doc in (
            ("local-reviewsensei", LOCAL_SKILL_INSTALL),
            ("github-reviewsensei", GITHUB_SKILL_INSTALL),
        ):
            with self.subTest(skill=name), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                scripts = [
                    b
                    for b in _fenced_blocks(install_doc, "sh")
                    if b.startswith("#!/bin/sh\n")
                ]
                self.assertEqual(len(scripts), 3, "expected install, update, remove")
                install_sh, update_sh, remove_sh = [
                    base / f"{label}.sh" for label in ("install", "update", "remove")
                ]
                for path, body in zip((install_sh, update_sh, remove_sh), scripts):
                    path.write_text(body + "\n", encoding="utf-8")
                    path.chmod(0o755)

                # Create a synthetic upstream repo with v1 and v2 commits.
                upstream = base / "upstream"
                upstream.mkdir()
                git_env = {
                    "PATH": os.environ.get("PATH", ""),
                    "HOME": str(base),
                    "GIT_CONFIG_NOSYSTEM": "1",
                }

                def ugit(*args: str) -> str:
                    return subprocess.run(
                        ["git", *args],
                        cwd=upstream,
                        env=git_env,
                        check=True,
                        capture_output=True,
                        text=True,
                    ).stdout.strip()

                ugit("init", "-q", "-b", "main")
                ugit("config", "user.name", "Test")
                ugit("config", "user.email", "test@example.invalid")
                dest_skill_dir = upstream / ".agents" / "skills" / name
                shutil.copytree(AGENT_SKILLS / name, dest_skill_dir)
                ugit("add", ".")
                ugit("commit", "-q", "-m", "v1")
                v1 = ugit("rev-parse", "HEAD")

                # Commit v2 (update SKILL.md comment) and an empty commit lacking the skill.
                (dest_skill_dir / "SKILL.md").write_text(
                    (dest_skill_dir / "SKILL.md").read_text(encoding="utf-8")
                    + "\n<!-- v2 -->\n",
                    encoding="utf-8",
                )
                ugit("add", ".")
                ugit("commit", "-q", "-m", "v2")
                v2 = ugit("rev-parse", "HEAD")

                shutil.rmtree(dest_skill_dir)
                ugit("add", "-A")
                ugit("commit", "-q", "-m", "missing skill")
                missing_rev = ugit("rev-parse", "HEAD")

                target = base / "target" / ".agents" / "skills" / name
                sibling = target.parent / "other-skill"
                sibling.mkdir(parents=True)
                (sibling / "keep.txt").write_text("keep", encoding="utf-8")
                backup_dir = base / "backups"

                def run_sh(script: Path, *args: str, env=None):
                    return subprocess.run(
                        ["/bin/sh", str(script), *args],
                        env=env or git_env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )

                # Bad revision fails cleanly.
                self.assertNotEqual(
                    run_sh(
                        install_sh, str(upstream), "deadbeef", str(target)
                    ).returncode,
                    0,
                )
                self.assertFalse(target.exists())

                # Missing skill folder fails cleanly.
                self.assertNotEqual(
                    run_sh(
                        install_sh, str(upstream), missing_rev, str(target)
                    ).returncode,
                    0,
                )
                self.assertFalse(target.exists())

                # Failed tar extraction fails cleanly without leaving target behind.
                bad_bin = base / "bad-bin"
                bad_bin.mkdir()
                bad_tar = bad_bin / "tar"
                bad_tar.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                bad_tar.chmod(0o755)
                bad_env = {
                    **git_env,
                    "PATH": str(bad_bin) + os.pathsep + git_env["PATH"],
                }
                self.assertNotEqual(
                    run_sh(
                        install_sh, str(upstream), v1, str(target), env=bad_env
                    ).returncode,
                    0,
                )
                self.assertFalse(target.exists())

                # Clean install v1 -> succeeds, idempotent re-run exits 0.
                self.assertEqual(
                    run_sh(install_sh, str(upstream), v1, str(target)).returncode, 0
                )
                self.assertTrue((target / "SKILL.md").is_file())
                self.assertEqual(
                    run_sh(install_sh, str(upstream), v1, str(target)).returncode, 0
                )

                # Custom edit protects against install overwrite, update, and remove.
                custom = target / "custom.txt"
                custom.write_text("user customization\n", encoding="utf-8")
                self.assertEqual(
                    run_sh(install_sh, str(upstream), v2, str(target)).returncode, 2
                )
                self.assertEqual(
                    run_sh(
                        update_sh,
                        str(upstream),
                        v1,
                        v2,
                        str(target),
                        str(backup_dir),
                    ).returncode,
                    2,
                )
                self.assertEqual(
                    run_sh(remove_sh, str(upstream), v1, str(target)).returncode, 2
                )
                self.assertTrue(custom.is_file())

                # Clean update v1 -> v2 creates backup and updates content.
                custom.unlink()
                res_upd = run_sh(
                    update_sh, str(upstream), v1, v2, str(target), str(backup_dir)
                )
                self.assertEqual(res_upd.returncode, 0, res_upd.stderr)
                self.assertTrue((backup_dir / f"{name}.{v1}" / "SKILL.md").is_file())
                self.assertIn(
                    "<!-- v2 -->", (target / "SKILL.md").read_text(encoding="utf-8")
                )

                # Clean remove deletes only target, leaving sibling untouched.
                res_rm = run_sh(remove_sh, str(upstream), v2, str(target))
                self.assertEqual(res_rm.returncode, 0, res_rm.stderr)
                self.assertFalse(target.exists())
                self.assertEqual(
                    (sibling / "keep.txt").read_text(encoding="utf-8"), "keep"
                )


if __name__ == "__main__":
    unittest.main()
