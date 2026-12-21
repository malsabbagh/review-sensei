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

    def test_documented_version_and_config_commands_run(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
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
            result = self._run(Path(temporary), "doctor", "--json")
            # A bare directory legitimately reports `action` for the
            # automated-review admission check; both documented verdicts are
            # exit 0 (configured checks passed) and exit 2 (action required).
            self.assertIn(result.returncode, (0, 2), result.stderr)
            report = json.loads(result.stdout)
            self.assertIn(report.get("status"), ("pass", "action"))
            self.assertIn("checks", report)
            self.assertTrue(
                any(check.get("name") == "package" for check in report["checks"])
            )

    def test_documented_plan_command_runs_on_a_bounded_diff(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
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
                    ["git", *args],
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
            )
            (project / "limits.py").write_text("LIMIT = 10\n", encoding="utf-8")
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
            )
            (project / "limits.py").write_text("LIMIT = 11\n", encoding="utf-8")
            run_git("add", "calc.py", "limits.py")
            # Add an independent unstaged edit to limits.py.
            (project / "limits.py").write_text("LIMIT = 12\n", encoding="utf-8")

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
                "pr-blocked-defect.json": ("failure", False, [], ["RS-ABC123"], []),
                "pr-missing-coverage.json": (
                    "action_required",
                    False,
                    [],
                    [],
                    ["src/parser.py"],
                ),
                "pr-active-writer.json": ("missing", False, [9001], [], []),
                "pr-stale-approval.json": ("missing", False, [], [], []),
                "pr-lost-response.json": ("missing", False, [], [], []),
            }
            for filename, (
                exp_check,
                exp_approval,
                exp_active,
                exp_blocking,
                exp_pending,
            ) in cases.items():
                with self.subTest(fixture=filename):
                    cmd = triage_snippet.replace(
                        "pr-blocked-defect.json", filename
                    ).replace("python3 ", f"{shlex.quote(sys.executable)} ", 1)
                    proc = subprocess.run(
                        cmd,
                        shell=True,
                        cwd=project,
                        env=env,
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
                    if filename == "pr-lost-response.json":
                        self.assertEqual(
                            out["hold"], "ambiguous_write_outcome:result_persistence"
                        )

            after = {
                p.relative_to(project).as_posix(): p.read_bytes()
                for p in sorted(project.rglob("*"))
                if p.is_file()
            }
            self.assertEqual(after, before)


if __name__ == "__main__":
    unittest.main()
