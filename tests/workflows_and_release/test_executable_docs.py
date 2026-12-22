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


if __name__ == "__main__":
    unittest.main()
