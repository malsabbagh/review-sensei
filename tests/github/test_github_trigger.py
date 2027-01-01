import ast
import io
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from review_sensei_github.setup import _pre_recovery_v5_workflow, _tagged_workflow
from review_sensei_github.trigger import (
    TriggerResolution,
    choose_head_sha,
    comment_mentions_sensei,
    extract_requested_commit,
    issue_comment_requests_full_review,
    issue_comment_requests_remaining,
    issue_comment_requests_rescan,
    resolve_issue_comment,
    resolve_pull_request_event,
    resolve_review_comment_event,
    write_github_output,
)
from review_sensei_github.trigger import (
    main as trigger_main,
)

from review_sensei.disposition import MAINTAINER_ACTIONS, parse_maintainer_command
from review_sensei.errors import ReviewInputError

ROOT = Path(__file__).resolve().parents[2]
REPO_CALLER = ROOT / ".github" / "workflows" / "review-sensei-review.yml"
EXAMPLE_CALLER = ROOT / "examples" / "github-actions" / "review-sensei-review.yml"
INLINE_RESOLVER_START = 'python - "$pull_json" "$EVENT_NAME" "$COMMENT_BODY" <<\'PY\'\n'
INLINE_RESOLVER_END = "\n          PY\n"


def _pull(*, head_sha: str = "b" * 40, base_sha: str = "a" * 40) -> dict[str, object]:
    return {
        "number": 7,
        "title": "Add provider profiles",
        "head": {"sha": head_sha, "ref": "feature/providers"},
        "base": {"sha": base_sha, "ref": "main"},
    }


def _resolution(**overrides: str) -> TriggerResolution:
    values = {
        "operation": "reply",
        "head_sha": "b" * 40,
        "head_ref": "feature/providers",
        "base_ref": "main",
        "base_sha": "a" * 40,
        "pull_request_number": "7",
    }
    values.update(overrides)
    return TriggerResolution(**values)


def inline_resolver_script(text: str) -> str:
    start = text.find(INLINE_RESOLVER_START)
    if start < 0:
        raise AssertionError("caller is missing the inline trigger resolver")
    start += len(INLINE_RESOLVER_START)
    end = text.find(INLINE_RESOLVER_END, start)
    if end < 0:
        raise AssertionError("inline trigger resolver terminator is missing")
    return textwrap.dedent(text[start:end] + "\n")


INLINE_COMMAND_PREFILTER_START = (
    'len(comment_body.encode("utf-8")) <= 16384 and re.search(r"'
)


LEGACY_INLINE_COMMAND_PREFILTER_START = (
    'len(comment_body.encode("utf-8")) <= 4096 and re.search(r"'
)


def inline_command_prefilter_paths(root: Path) -> set[str]:
    """Inventory source copies without traversing concurrent build output."""
    markers = (
        INLINE_COMMAND_PREFILTER_START.encode("utf-8"),
        LEGACY_INLINE_COMMAND_PREFILTER_START.encode("utf-8"),
    )
    pruned = {
        ".claude",
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "__pycache__",
        "node_modules",
    }
    found: set[str] = set()
    for directory, subdirectories, files in os.walk(root):
        subdirectories[:] = [name for name in subdirectories if name not in pruned]
        # Both Python package roots have generated build destinations. Keep
        # arbitrary source directories named build/dist in the inventory.
        if Path(directory) in {root, root / "packages/python/review-sensei-github"}:
            subdirectories[:] = [
                name for name in subdirectories if name not in {"build", "dist"}
            ]
        for name in files:
            path = Path(directory) / name
            data = path.read_bytes()
            if any(marker in data for marker in markers):
                found.add(path.relative_to(root).as_posix())
    return found


def inline_command_prefilter(text: str) -> re.Pattern[str]:
    """Return the inline command prefilter exactly as the heredoc evaluates it.

    The template stores the pattern in a raw Python string literal, so a
    doubled backslash is a literal backslash to the regex engine. Parsing the
    literal instead of retyping the grammar is what keeps this test honest.
    The call's flag argument is part of the grammar contract too: every copy
    must compile with `re.IGNORECASE`, so a copy that drops or changes the
    flags fails here instead of passing on a pattern-string equality check.
    """

    start = text.find(INLINE_COMMAND_PREFILTER_START)
    if start < 0:
        raise AssertionError("caller is missing the inline command prefilter")
    start += len(INLINE_COMMAND_PREFILTER_START)
    end = text.find('"', start)
    if end < 0:
        raise AssertionError("inline command prefilter terminator is missing")
    literal = text[start:end]
    if not text[end + 1 :].startswith(", comment_body, re.IGNORECASE)"):
        raise AssertionError(
            "inline command prefilter flags changed; every copy must compile "
            "with re.IGNORECASE"
        )
    return re.compile(ast.literal_eval(f'r"{literal}"'), re.IGNORECASE)


def command_parity_cases() -> list[dict[str, object]]:
    fixture_path = ROOT / "tests" / "fixtures" / "maintainer-command-parity.json"
    return json.loads(fixture_path.read_text(encoding="utf-8"))


def parses_as_command(body: str) -> bool:
    """Return the authoritative parser's decision for a comment body.

    The parser refuses some bodies by raising, so an exception is a rejection
    rather than a test error.
    """

    try:
        return parse_maintainer_command(body, actor="test-maintainer") is not None
    except ReviewInputError:
        return False


def repaired_command(body: str) -> str:
    """Return a body with the documented over-acceptance dimensions removed.

    The prefilter may only be wider than the parser along four axes: the
    mention token's casing (the regex is case-insensitive, the parser's
    mention is not), a second mention on a later line (the regex matches any
    mention at a line boundary while the parser anchors on the first mention),
    `\\s` against the parser's ASCII separator bound, and the disposition
    reason value (emptiness, printability, the 512-byte bound). Lowercasing
    the mention, dropping everything from a later mention, collapsing
    whitespace, and replacing the reason with a short printable one must
    therefore yield a body the parser accepts; a body that still fails is a
    shape no documented rule covers.
    """

    repaired = re.sub(r"(?i)@(?:reviewsensei|sensei)", "@sensei", body)
    repaired = re.sub(r"\s+", " ", repaired)
    if parses_as_command(repaired):
        return repaired
    without_later_mention = re.sub(r"\s+@sensei\b.*", "", repaired)
    if parses_as_command(without_later_mention):
        return without_later_mention
    head, separator, _ = repaired.rpartition("--reason")
    if not separator:
        return repaired
    return f"{head}{separator} accepted"


def command_corpus() -> list[str]:
    """Enumerate command-shaped bodies from the grammar rather than by hand.

    The fixed fixture pins behavior for known shapes; this corpus spells the
    grammar's own tokens, separators, casing, and reason variants so a parser
    addition the prefilter cannot route fails here instead of falling through
    to a conversational reply at runtime.
    """

    fingerprint16 = "0123456789abcdef"
    fingerprint64 = "abcdef0123456789" * 4
    commands = (
        "review status",
        "review pause",
        "review continue",
        "review continue --rounds 0",
        "review continue --rounds 1",
        "review reenroll",
        "verify",
        f"dismiss {fingerprint16} --reason x",
        f"defer {fingerprint64} --reason x",
        f"accept-risk {fingerprint16} --reason x",
        "I reviewed the media files and I approve",
        "accept-coverage-uncertainty --reason x",
        "review accept-coverage-uncertainty --reason x",
        "override RS-ABCDEF acceptable risk",
        "override RS-ABCDEF",
        "RS-ABCDEF is acceptable risk",
        f"dismiss {fingerprint16.upper()} --reason x",
        f"dismiss {fingerprint16[:-1]} --reason x",
        f"dismiss {fingerprint64}a --reason x",
    )
    reasons = (
        "x",
        "accepted reason",
        '"quoted reason"',
        '""',
        "\u2003",
        "é",
        "a" * 512,
        "a" * 513,
        "x\ny",
        "x --reason y",
    )
    bodies: list[str] = []
    for command, mention, prefix, separator, suffix in itertools.product(
        commands,
        (
            "@sensei",
            "@Sensei",
            "@SENSEI",
            "@reviewsensei",
            "@ReviewSensei",
            "@REVIEWSENSEI",
        ),
        ("", "note ", "note\n", "> "),
        (" ", "\t", "\n", "  "),
        ("", " ", "\n", " trailing"),
    ):
        tokenized = re.sub(r"\s+", lambda _match: separator, command)
        bodies.append(f"{prefix}{mention}{separator}{tokenized}{suffix}")
    for reason, prefix, separator in itertools.product(
        reasons, ("", "note ", "x"), (" ", "\t", "\n", "  ")
    ):
        bodies.append(
            f"{prefix}@sensei{separator}dismiss{separator}{fingerprint16}"
            f"{separator}--reason{separator}{reason}"
        )
    # The mention loop above spells a single casing per body; a mixed-case
    # mention paired with a case-sensitive action token must still repair, so
    # the over-acceptance set pins that interaction explicitly.
    bodies.append("@SeNsEi review ReEnRoLl")
    return bodies


class GitHubTriggerTests(unittest.TestCase):
    def test_narrative_and_quoted_rescan_mentions_remain_discussions(self):
        summary = "@sensei Summary: the previous rescan completed.\n"
        summary += "x" * (8702 - len(summary.encode("utf-8")))
        for body in (
            summary,
            "@reviewsensei why did the rescan fail?",
            "@sensei please re-scan commit bbbbbbb",
            "@sensei re scan this PR",
            "Earlier we used @reviewsensei rescan",
            "> @reviewsensei rescan",
            "`@reviewsensei rescan`",
            "```\n@reviewsensei rescan\n```",
            "@reviewsensei rescan\nThis is a historical example.",
            "@reviewsensei\nrescan",
            "@sensei rescan commit bbbbbb",
            "@sensei rescan commit " + "b" * 41,
            "@sensei rescan commit not-a-sha",
        ):
            with self.subTest(body=body[:100]):
                self.assertFalse(issue_comment_requests_rescan(body))
                self.assertEqual(
                    resolve_issue_comment(body, _pull()).operation, "reply"
                )

    def test_explicit_rescan_comment_limit_is_utf8_bytes(self):
        command = "@reviewsensei rescan"
        at_limit = command + " " * (4096 - len(command.encode("utf-8")))
        self.assertTrue(issue_comment_requests_rescan(at_limit))
        self.assertEqual(resolve_issue_comment(at_limit, _pull()).operation, "review")
        for body in (at_limit + " ", at_limit + "\r\n"):
            with self.subTest(size=len(body.encode("utf-8"))):
                self.assertFalse(issue_comment_requests_rescan(body))
                with self.assertRaisesRegex(ValueError, "exceeds 4096 UTF-8 bytes"):
                    resolve_issue_comment(body, _pull())

    def test_canonical_handle_rescan_and_nonmatches(self):
        for alias in ("@reviewsensei", "@ReviewSensei", "@REVIEWSENSEI", "@sensei"):
            with self.subTest(alias=alias):
                self.assertTrue(comment_mentions_sensei(alias))
                self.assertEqual(
                    resolve_issue_comment(
                        f"{alias} re-scan commit bbbbbbb", _pull()
                    ).operation,
                    "review",
                )
                self.assertEqual(
                    resolve_issue_comment(f"{alias} review status", _pull()).operation,
                    "command",
                )
                self.assertEqual(
                    resolve_review_comment_event(f"{alias} fixed?", _pull()).operation,
                    "reply",
                )
        for body in (
            "@reviewsenseiish re-scan",
            "x@ReviewSensei re-scan",
            "@reviewsensei-bot re-scan",
            "@review-sensei re-scan",
            "@review sensei re-scan",
        ):
            with self.subTest(body=body):
                self.assertFalse(comment_mentions_sensei(body))
                self.assertFalse(issue_comment_requests_rescan(body))

    def test_rescan_keeps_unicode_boundaries_but_command_parser_requires_ascii(self):
        for alias in ("@sensei", "@reviewsensei", "@ReviewSensei", "@REVIEWSENSEI"):
            for separator in ("\u00a0", "\u2003", "\u3000"):
                with self.subTest(alias=alias, separator=separator):
                    body = f"{separator}{alias}{separator}re-scan"
                    self.assertFalse(issue_comment_requests_rescan(body))
                    self.assertEqual(
                        resolve_issue_comment(body, _pull()).operation, "reply"
                    )
                    command = f"{separator}{alias}{separator}review pause"
                    self.assertEqual(
                        resolve_issue_comment(command, _pull()).operation, "reply"
                    )
                    self.assertIsNone(parse_maintainer_command(command, actor="alice"))

    def test_issue_comment_requests_rescan(self):
        self.assertTrue(issue_comment_requests_rescan("@sensei re-scan commit 016017b"))
        self.assertTrue(issue_comment_requests_rescan("@sensei re scan"))
        self.assertTrue(issue_comment_requests_rescan("@sensei Re-Scan"))
        self.assertFalse(issue_comment_requests_rescan("@sensei what changed?"))
        self.assertFalse(issue_comment_requests_rescan("please re-scan"))
        self.assertFalse(issue_comment_requests_rescan("@SENSEI please re-scan"))
        self.assertFalse(issue_comment_requests_rescan("@sensei I rescanned the diff"))
        self.assertFalse(issue_comment_requests_rescan("@sensei rescanning now"))

    def test_maintainer_commands_route_to_the_command_operation(self):
        resolution = resolve_issue_comment("@sensei review pause", _pull())
        self.assertEqual(resolution.operation, "command")

    def test_every_parser_accepted_command_routes_to_the_command_operation(self):
        # The prefilter is deliberately narrower work than the parser, so the
        # invariant is one-directional: anything the authoritative parser
        # accepts must reach the hosted command handler instead of falling
        # through to a conversational reply.
        cases = command_parity_cases()
        accepted = [case["body"] for case in cases if case["accepted"]]
        self.assertIn("@sensei review reenroll", accepted)
        self.assertGreater(len(accepted), 0)
        for body in accepted:
            with self.subTest(body=body):
                self.assertEqual(
                    resolve_issue_comment(body, _pull()).operation, "command"
                )

    def test_oversized_maintainer_command_does_not_reach_command_execution(self):
        resolution = resolve_issue_comment(
            "@sensei review pause " + ("x" * 16384), _pull()
        )
        self.assertEqual(resolution.operation, "reply")

    def test_multibyte_padding_past_the_byte_bound_stays_out_of_command_execution(
        self,
    ):
        # Ideographic spaces are whitespace to str.strip() at three bytes each,
        # so this body stays command-shaped while passing 16384 bytes. A
        # character bound would route it to command instead of reply.
        body = "@sensei" + "\N{IDEOGRAPHIC SPACE}" * 6000 + "review pause"
        self.assertEqual(len(body), 6019)
        self.assertEqual(len(body.encode("utf-8")), 18019)
        self.assertEqual(resolve_issue_comment(body, _pull()).operation, "reply")

    def test_multibyte_command_reason_is_bounded_in_bytes(self):
        reason = "\N{LATIN SMALL LETTER E WITH ACUTE}" * 300
        self.assertLessEqual(len(reason), 512)
        self.assertGreater(len(reason.encode("utf-8")), 512)
        resolution = resolve_issue_comment(
            "@sensei dismiss " + "a" * 20 + " --reason " + reason, _pull()
        )
        self.assertEqual(resolution.operation, "reply")

    def test_command_body_byte_boundary_is_inclusive_at_16384(self):
        # 16365 ASCII spaces between @sensei and review pause keep the command
        # standalone and ASCII-separated, putting the body on the 16384-byte ceiling.
        padding = " " * 16365
        at_bound = "@sensei" + padding + "review pause"
        self.assertEqual(len(at_bound.encode("utf-8")), 16384)
        self.assertEqual(resolve_issue_comment(at_bound, _pull()).operation, "command")

        # One extra ASCII space pushes the body to 16385 bytes, so the byte ceiling
        # routes it to reply.
        over_bound = "@sensei" + padding + " " + "review pause"
        self.assertEqual(len(over_bound.encode("utf-8")), 16385)
        self.assertEqual(resolve_issue_comment(over_bound, _pull()).operation, "reply")

    def test_override_accepts_100_ids_and_rejects_101(self):
        ids_100 = [f"RS-{i:06x}" for i in range(100)]
        body_100 = (
            "@reviewsensei override " + " ".join(ids_100) + ' --reason "batch verified"'
        )
        self.assertEqual(resolve_issue_comment(body_100, _pull()).operation, "command")
        cmd = parse_maintainer_command(body_100, actor="alice")
        self.assertIsNotNone(cmd)
        self.assertEqual(len(cmd.finding_references), 100)

        ids_101 = [f"RS-{i:06x}" for i in range(101)]
        body_101 = (
            "@reviewsensei override " + " ".join(ids_101) + ' --reason "too many"'
        )
        self.assertEqual(resolve_issue_comment(body_101, _pull()).operation, "reply")
        self.assertIsNone(parse_maintainer_command(body_101, actor="alice"))

    def test_comment_mentions_sensei_matches_workflow_gate(self):
        self.assertTrue(comment_mentions_sensei("@sensei please re-scan"))
        self.assertFalse(comment_mentions_sensei("@SENSEI please re-scan"))

    def test_extract_requested_commit(self):
        self.assertEqual(
            extract_requested_commit("@sensei please re-scan commit 016017b"),
            "016017b",
        )
        self.assertEqual(
            extract_requested_commit(f"@sensei re-scan commit {('c' * 40)}"),
            "c" * 40,
        )
        self.assertIsNone(extract_requested_commit("@sensei what changed?"))
        self.assertIsNone(
            extract_requested_commit("@sensei please re-scan issue 1234567")
        )
        self.assertIsNone(
            extract_requested_commit(
                "@sensei please re-scan this PR. It contains the hash 1234567."
            )
        )
        self.assertIsNone(extract_requested_commit(f"@sensei re-scan {('c' * 40)}"))
        self.assertIsNone(extract_requested_commit(None))  # type: ignore[arg-type]
        for command in ("review", "rescan", "review remaining"):
            with self.subTest(command=command):
                self.assertEqual(
                    extract_requested_commit(f"@reviewsensei {command} commit ABCDEF0"),
                    "abcdef0",
                )

    def test_choose_head_sha_accepts_prefix_or_exact_match(self):
        pull = _pull()
        self.assertEqual(choose_head_sha(pull, None), "b" * 40)
        self.assertEqual(choose_head_sha(pull, "bbbbbbb"), "b" * 40)
        self.assertEqual(choose_head_sha(pull, "b" * 40), "b" * 40)
        with self.assertRaisesRegex(ValueError, "does not match") as mismatch:
            choose_head_sha(pull, "c" * 40)
        self.assertNotIn("c" * 40, str(mismatch.exception))

    def test_resolve_rejects_double_dot_git_refs(self):
        pull = _pull()
        pull["head"] = {"sha": "b" * 40, "ref": "feature/../main"}
        with self.assertRaisesRegex(ValueError, "identity metadata is invalid"):
            resolve_pull_request_event(pull)
        pull = _pull()
        pull["head"] = {"sha": "b" * 40, "ref": "feature/trailing/"}
        with self.assertRaisesRegex(ValueError, "identity metadata is invalid"):
            resolve_pull_request_event(pull)

    def test_resolve_rejects_unsafe_git_refs(self):
        pull = _pull()
        pull["head"] = {"sha": "b" * 40, "ref": "feature/$(whoami)"}
        with self.assertRaisesRegex(ValueError, "identity metadata is invalid"):
            resolve_pull_request_event(pull)

    def test_resolve_issue_comment_rescan_routes_to_review(self):
        resolution = resolve_issue_comment(
            "@sensei re-scan commit 016017b",
            _pull(head_sha="016017b" + ("0" * 33)),
        )
        self.assertEqual(resolution.operation, "review")
        self.assertEqual(resolution.head_sha, "016017b" + ("0" * 33))

    def test_issue_review_command_parity_with_worker(self):
        fixture = ROOT / "tests" / "fixtures" / "issue-review-command-parity.json"
        fixture_data = json.loads(fixture.read_text(encoding="utf-8"))
        head = fixture_data["head_sha"]
        pull = _pull(head_sha=head)
        for case in [*fixture_data["cases"], *fixture_data["padded_cases"]]:
            body = case["body"]
            if "characters" in case:
                suffix = case.get("suffix", "")
                body = (
                    body.ljust(case["characters"] - len(suffix), case["fill"]) + suffix
                )
            action = case["trigger"]
            with self.subTest(body=body[:80], action=action):
                self.assertEqual(
                    issue_comment_requests_full_review(body), case["full_review"]
                )
                self.assertEqual(
                    issue_comment_requests_rescan(body), action == "rescan"
                )
                self.assertEqual(
                    issue_comment_requests_remaining(body), action == "remaining"
                )
                if action == "size_error":
                    with self.assertRaisesRegex(ValueError, "exceeds 4096 UTF-8 bytes"):
                        resolve_issue_comment(body, pull)
                    continue
                operation = "review" if action in {"rescan", "remaining"} else action
                resolution = resolve_issue_comment(body, pull)
                self.assertEqual(
                    (resolution.operation, resolution.head_sha), (operation, head)
                )

    def test_oversized_analysis_comment_classification(self):
        for oversized in (
            "@reviewsensei" + "\t" * 4096 + "review",
            "@reviewsensei review remaining".ljust(4097),
            "@reviewsensei review".ljust(65_536),
        ):
            with self.subTest(size=len(oversized)):
                self.assertFalse(issue_comment_requests_full_review(oversized))
                self.assertFalse(issue_comment_requests_remaining(oversized))
                with self.assertRaisesRegex(ValueError, "exceeds 4096 UTF-8 bytes"):
                    resolve_issue_comment(oversized, _pull())

        for discussion in (
            "@reviewsensei review".ljust(16384) + " status",
            "Discussion ".ljust(4096, "x") + " @reviewsensei review",
            "@reviewsensei re  scan".ljust(4097),
            "@reviewsensei review".ljust(65_537),
        ):
            with self.subTest(size=len(discussion.encode("utf-8"))):
                self.assertFalse(issue_comment_requests_full_review(discussion))
                self.assertEqual(
                    resolve_issue_comment(discussion, _pull()).operation, "reply"
                )

    def test_review_comment_rejects_moved_head(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            resolve_issue_comment(
                f"@reviewsensei review commit {'c' * 40}",
                _pull(),
            )

    def test_full_review_excludes_maintainer_commands(self):
        for body in (
            "@reviewsensei review pause",
            "@reviewsensei review continue",
            "@reviewsensei review reenroll",
            "@reviewsensei review accept-coverage-uncertainty --reason verified",
        ):
            with self.subTest(body=body):
                self.assertFalse(issue_comment_requests_full_review(body))
                self.assertEqual(
                    resolve_issue_comment(body, _pull()).operation, "command"
                )

    def test_resolve_issue_comment_mention_routes_to_reply(self):
        resolution = resolve_issue_comment(
            "@sensei what changed in the provider defaults?",
            _pull(),
        )
        self.assertEqual(resolution.operation, "reply")
        self.assertEqual(resolution.head_sha, "b" * 40)

    def test_resolve_pull_request_event(self):
        resolution = resolve_pull_request_event(_pull())
        self.assertEqual(resolution.operation, "review")
        self.assertEqual(resolution.pull_request_number, "7")

    def test_resolve_requires_pull_request_number(self):
        pull = _pull()
        pull["number"] = 0
        with self.assertRaisesRegex(ValueError, "pull request number is invalid"):
            resolve_pull_request_event(pull)

    def test_resolve_review_comment_event(self):
        resolution = resolve_review_comment_event("@sensei fixed?", _pull())
        self.assertEqual(resolution.operation, "reply")
        self.assertEqual(resolution.head_sha, "b" * 40)
        self.assertEqual(resolution.pull_request_number, "7")

    def test_write_github_output_writes_only_invocation_fields(self):
        # The resolver states invocation data and nothing else: no title, no
        # policy flags. A caller that is not the ReviewSensei repository cannot
        # describe a pull request's title here, and the reusable workflow reads
        # the authoritative title from its own authenticated preflight.
        resolution = _resolution()
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "github-output"
            with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
                write_github_output(resolution)
            text = output.read_text(encoding="utf-8")
        self.assertEqual(
            text,
            "operation=reply\n"
            f"head_sha={'b' * 40}\n"
            "head_ref=feature/providers\n"
            "base_ref=main\n"
            f"base_sha={'a' * 40}\n"
            "pull_request_number=7\n",
        )

    def test_write_github_output_requires_github_output(self):
        resolution = _resolution()
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "GITHUB_OUTPUT is unavailable"):
                write_github_output(resolution)


class InlineCallerResolverTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Actions fallback executes POSIX Bash")
    def test_migrated_caller_routes_commands_without_a_local_python_resolver(self):
        from review_sensei_github.cli import main as github_main
        from strict_workflow_yaml import load_workflow

        runner = "${{ vars.RUNNER_LABEL || 'ubuntu-latest' }}"
        runner_line = f"      hosted_runner: {runner}"
        stale = re.sub(
            r"(?m)^    with:$",
            lambda match: match.group(0) + "\n" + runner_line,
            _pre_recovery_v5_workflow("v5"),
            count=1,
        ).replace("    runs-on: ubuntu-latest", f"    runs-on: {runner}", 1)
        coverage = (
            "@reviewsensei accept-coverage-uncertainty --reason assessed remaining risk"
        )
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workflow = root / ".github/workflows/review-sensei-review.yml"
            workflow.parent.mkdir(parents=True)
            workflow.write_text(stale)
            # Exercise the emitted shell, including its file-existence branch.
            # Both GitHub metadata and the Python executable are local fixtures.
            self.assertFalse(
                (root / "src/review_sensei/hosting/github/trigger.py").exists()
            )
            binaries = root / "bin"
            binaries.mkdir()
            (binaries / "python").symlink_to(sys.executable)
            gh = binaries / "gh"
            gh.write_text("#!/bin/sh\nprintf '%s' \"$FAKE_PULL_JSON\"\n")
            gh.chmod(0o755)
            output = root / "output"

            def resolve(caller, body):
                step = next(
                    step
                    for step in load_workflow(caller)["jobs"]["resolve-trigger"][
                        "steps"
                    ]
                    if step.get("id") == "resolve"
                )
                output.unlink(missing_ok=True)
                completed = subprocess.run(
                    [bash, "-c", step["run"]],
                    cwd=root,
                    env={
                        **os.environ,
                        "PATH": str(binaries) + os.pathsep + os.environ.get("PATH", ""),
                        "EVENT_NAME": "issue_comment",
                        "REPOSITORY": "owner/repo",
                        "PULL_REQUEST": "7",
                        "COMMENT_BODY": body,
                        "RUNNER_TEMP": str(root),
                        "GITHUB_OUTPUT": str(output),
                        "FAKE_PULL_JSON": json.dumps(_pull()),
                    },
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                return dict(
                    line.split("=", 1) for line in output.read_text().splitlines()
                )

            self.assertEqual(resolve(stale, coverage)["operation"], "reply")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    github_main(["setup", "--check", "--context-root", str(root)]), 2
                )
                self.assertEqual(
                    github_main(
                        ["setup", "--migrate", "--write", "--context-root", str(root)]
                    ),
                    0,
                )
                self.assertEqual(
                    github_main(["setup", "--check", "--context-root", str(root)]), 0
                )
            migrated = workflow.read_text()
            self.assertEqual(migrated.count(runner_line), 1)
            self.assertIn(f"    runs-on: {runner}", migrated)
            commands = [
                case["body"] for case in command_parity_cases() if case["accepted"]
            ]
            self.assertIn(
                "@reviewsensei accept-coverage-uncertainty --reason remaining slices manually audited",
                commands,
            )
            for caller in (migrated, _tagged_workflow("v5")):
                for body in [coverage, *commands]:
                    with self.subTest(body=body):
                        resolved = resolve(caller, body)
                        self.assertEqual(
                            resolved,
                            {
                                "operation": "command",
                                "head_sha": "b" * 40,
                                "head_ref": "feature/providers",
                                "base_ref": "main",
                                "base_sha": "a" * 40,
                                "pull_request_number": "7",
                            },
                        )
                for body in (
                    "> " + coverage,
                    "Earlier we used " + coverage,
                    "@reviewsensei why is coverage partial?",
                ):
                    with self.subTest(body=body):
                        self.assertEqual(resolve(caller, body)["operation"], "reply")

    def test_generated_callers_run_trigger_as_a_standalone_script(self):
        expected = 'PYTHONPATH=src python "$resolver"'
        for name, text in (
            ("example", EXAMPLE_CALLER.read_text(encoding="utf-8")),
            ("generated", _tagged_workflow("v5")),
        ):
            with self.subTest(name=name):
                self.assertIn(expected, text)
                self.assertNotIn(
                    "PYTHONPATH=src python -m review_sensei_github.trigger",
                    text,
                )

    def test_standalone_trigger_script_does_not_require_package_dependencies(self):
        resolver = (
            ROOT
            / "packages"
            / "python"
            / "review-sensei-github"
            / "src"
            / "review_sensei_github"
            / "trigger.py"
        )
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(
            ROOT / "packages" / "python" / "review-sensei-github" / "src"
        )
        result = subprocess.run(
            [sys.executable, str(resolver), "--help"],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Resolve ReviewSensei workflow trigger metadata", result.stdout)

    def test_generated_callers_embed_the_same_inline_resolver(self):
        example = EXAMPLE_CALLER.read_text(encoding="utf-8")
        generated = _tagged_workflow("v5")
        self.assertEqual(
            inline_resolver_script(example), inline_resolver_script(generated)
        )

    def test_inline_rescan_routing_requires_the_same_explicit_command(self):
        script = inline_resolver_script(EXAMPLE_CALLER.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            pull = root / "pull.json"
            pull.write_text(json.dumps(_pull()))
            for body, operation in (
                ("@reviewsensei rescan", "review"),
                ("@reviewsensei review remaining", "review"),
                ("@reviewsensei review remaining commit BBBBBBB", "review"),
                ("@reviewsensei review remaining\n", "review"),
                ("@reviewsensei review remaining\t\r\n", "review"),
                ("@reviewsensei review remaining\f", "reply"),
                ("@reviewsensei review remaining\v", "reply"),
                ("@reviewsensei review remaining\u00a0", "reply"),
                ("@reviewsensei review remaining commit BBBBBBB\f", "reply"),
                ("> @reviewsensei review remaining", "reply"),
                ("@reviewsensei review remaining commit not-a-sha", "reply"),
                ("@ReviewSensei re-scan commit BBBBBBB", "review"),
                ("@sensei why did the previous rescan fail?", "reply"),
                ("> @reviewsensei rescan", "reply"),
                ("```\n@reviewsensei rescan\n```", "reply"),
                ("@sensei rescan commit not-a-sha", "reply"),
                (
                    "@sensei defer abcd1234abcd1234 --reason historical rescan evidence",
                    "command",
                ),
                ("@sensei Summary: previous rescan. " + "x" * 8702, "reply"),
            ):
                with self.subTest(body=body[:100]):
                    output = root / "output"
                    output.unlink(missing_ok=True)
                    result = subprocess.run(
                        [sys.executable, "-", str(pull), "issue_comment", body],
                        input=script,
                        capture_output=True,
                        text=True,
                        env={**os.environ, "GITHUB_OUTPUT": str(output)},
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"operation={operation}\n", output.read_text())
                    self.assertEqual(
                        resolve_issue_comment(body, _pull()).operation, operation
                    )
            for body in (
                "@sensei rescan" + " " * 4096,
                "@sensei rescan" + "\u3000" * 1400,
            ):
                output.unlink(missing_ok=True)
                result = subprocess.run(
                    [sys.executable, "-", str(pull), "issue_comment", body],
                    input=script,
                    capture_output=True,
                    text=True,
                    env={**os.environ, "GITHUB_OUTPUT": str(output)},
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn("exceeds 4096 UTF-8 bytes", result.stderr)
                self.assertFalse(output.exists())

    def test_embedded_command_prefilter_covers_every_parser_accepted_command(self):
        prefilter = inline_command_prefilter(EXAMPLE_CALLER.read_text(encoding="utf-8"))
        for name, text in (
            ("generated", _tagged_workflow("v5")),
            (
                "worker-template",
                (ROOT / "deploy" / "cloudflare" / "src" / "setup-content.ts")
                .read_text(encoding="utf-8")
                .split("function resolveTriggerWorkflowTemplate(", 1)[1],
            ),
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    inline_command_prefilter(text).pattern, prefilter.pattern
                )
        for case in command_parity_cases():
            body = case["body"]
            with self.subTest(body=body):
                self.assertEqual(parses_as_command(body), case["accepted"])
        # The invariant that keeps the feature working: a command the
        # authoritative parser accepts must never fall through to a
        # conversational reply on a caller without the packaged module. The
        # accepted side is derived from the parser, so a grammar change that
        # the prefilter cannot route fails here instead of misrouting at
        # runtime.
        accepted = 0
        for body in command_corpus():
            if not parses_as_command(body):
                continue
            accepted += 1
            with self.subTest(body=body):
                self.assertTrue(prefilter.search(body) is not None)
        self.assertGreater(accepted, 200)
        # Over-acceptance is bounded by the documented dimensions rather than
        # by a hand-pinned list: every corpus body the prefilter matches while
        # the parser rejects must become parser-accepted once its whitespace is
        # ASCII and its reason is short and printable.
        over_accepted = [
            body
            for body in command_corpus()
            if not parses_as_command(body) and prefilter.search(body) is not None
        ]
        for body in over_accepted:
            with self.subTest(body=body):
                self.assertTrue(
                    parses_as_command(repaired_command(body)),
                    "prefilter matched a shape outside the documented "
                    "over-acceptance dimensions",
                )
        self.assertGreater(len(over_accepted), 0)
        # The prefilter is allowed to be wider than the parser because the
        # reusable workflow re-parses the body and fails closed on
        # "not-a-command". These eleven fixture bodies differ on purpose: a
        # mention whose casing the case-insensitive regex accepts (including
        # a mixed-case mention paired with a case-sensitive action token), a
        # second mention on a later line (the regex matches any mention at a line
        # boundary while the parser anchors on the first mention of the
        # body), reasons that the parser bounds by emptiness, by printable
        # ASCII, or by 512 bytes, and separators that the parser restricts to
        # ASCII whitespace while the prefilter uses \s. Any other difference
        # means the two grammars drifted. Each member is also driven through
        # the repair harness, so a body that is not on a documented axis fails
        # against the contract rather than only against the snapshot; the
        # snapshot below still stays, because it catches an on-axis body that
        # was not deliberately added to the fixture.
        fingerprint = "abcd1234abcd1234"
        over_accepted = {
            case["body"]
            for case in command_parity_cases()
            if not case["accepted"] and prefilter.search(case["body"]) is not None
        }
        for body in over_accepted:
            with self.subTest(body=body):
                self.assertTrue(
                    parses_as_command(repaired_command(body)),
                    "fixture body is over-accepted outside the documented "
                    "over-acceptance dimensions",
                )
        legacy_expected = {
            "@Sensei review pause",
            "@SENSEI review pause",
            "@SeNsEi review ReEnRoLl",
            f'@sensei dismiss {fingerprint} --reason ""',
            f'@sensei dismiss {fingerprint} --reason "accepted"\u2003',
            f"@sensei dismiss {fingerprint} --reason " + "x" * 513,
        }
        # Preserve each raw handle in the snapshot. Rewriting actual bodies to
        # @sensei would conceal which alias introduced an unexpected shape.
        expected = (
            legacy_expected
            | {
                body.replace("@sensei", alias)
                for body in legacy_expected
                if "@sensei" in body
                for alias in ("@reviewsensei", "@ReviewSensei", "@REVIEWSENSEI")
            }
            | {'@reviewsensei override RS-ABCDEF --reason ""'}
        )
        self.assertEqual(over_accepted, expected)

    def test_command_corpus_covers_every_maintainer_action(self):
        """The corpus must exercise every action the parser can return.

        The fixture pins accepted shapes for known bodies; this fails when the
        grammar gains an action token the generated corpus does not spell, so
        the derived accepted set cannot silently miss it.
        """

        actions: set[str] = set()
        for body in command_corpus():
            try:
                command = parse_maintainer_command(body, actor="test-maintainer")
            except ReviewInputError:
                continue
            if command is not None:
                actions.add(command.action)
        self.assertEqual(actions, set(MAINTAINER_ACTIONS))

    def test_inline_command_prefilter_copies_are_enumerated(self):
        """A new prefilter copy must be a deliberate act.

        The grammar lives in six byte-locked artifacts plus the two tests
        that read them; a copy added anywhere else should fail here with the
        new path named instead of passing as an unguarded drift site. The two
        fixture copies are the frozen managed-v4 caller bytes, additionally
        pinned by the MERGE_FOCUSED_V4_CALLER_SHA256 digest in both languages.
        """

        self.assertEqual(
            inline_command_prefilter_paths(ROOT),
            {
                "deploy/cloudflare/fixtures/merge-focused-v4-caller.yml",
                "deploy/cloudflare/fixtures/released-v5-keyword-rescan-caller.yml",
                "deploy/cloudflare/fixtures/released-v5-pre-batch-100-caller.yml",
                "deploy/cloudflare/fixtures/released-v5-pre-override-reason-caller.yml",
                "deploy/cloudflare/fixtures/released-v5-pre-recovery-caller.yml",
                "deploy/cloudflare/fixtures/sensei-only-v5-caller.yml",
                "deploy/cloudflare/src/setup-content.ts",
                "deploy/cloudflare/test/setup-content.test.ts",
                "examples/github-actions/review-sensei-review.yml",
                "packages/python/review-sensei-github/src/review_sensei_github/fixtures/merge-focused-v4-caller.yml",
                "packages/python/review-sensei-github/src/review_sensei_github/fixtures/released-v5-keyword-rescan-caller.yml",
                "packages/python/review-sensei-github/src/review_sensei_github/fixtures/released-v5-pre-batch-100-caller.yml",
                "packages/python/review-sensei-github/src/review_sensei_github/fixtures/released-v5-pre-override-reason-caller.yml",
                "packages/python/review-sensei-github/src/review_sensei_github/fixtures/released-v5-pre-recovery-caller.yml",
                "packages/python/review-sensei-github/src/review_sensei_github/fixtures/sensei-only-v5-caller.yml",
                "packages/python/review-sensei-github/src/review_sensei_github/setup.py",
                "tests/github/test_github_trigger.py",
            },
        )

    def test_prefilter_inventory_ignores_disappearing_build_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sources = {
                "src/unexpected.py",
                "src/build/unexpected.py",
                "src/dist/unexpected.py",
                "packages/python/review-sensei-github/src/build/unexpected.py",
                "packages/python/review-sensei-github/src/dist/unexpected.py",
            }
            for relative in sources:
                source = root / relative
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(INLINE_COMMAND_PREFILTER_START.encode("utf-8"))
            generated = []
            for package_root in (root, root / "packages/python/review-sensei-github"):
                for directory in ("build", "dist"):
                    cache = package_root / directory / "npm-tmp" / "node-compile-cache"
                    cache.mkdir(parents=True)
                    output = cache / "vanishing-cache"
                    output.write_bytes(b"temporary build data")
                    generated.append(output)
            read_bytes = Path.read_bytes

            def read_source(path):
                if path in generated:
                    path.unlink()
                return read_bytes(path)

            with mock.patch.object(Path, "read_bytes", read_source):
                self.assertEqual(inline_command_prefilter_paths(root), sources)

    def test_prefilter_inventory_does_not_hide_missing_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "unexpected.py"
            source.write_bytes(INLINE_COMMAND_PREFILTER_START.encode("utf-8"))
            read_bytes = Path.read_bytes

            def read_source(path):
                path.unlink()
                return read_bytes(path)

            with mock.patch.object(Path, "read_bytes", read_source):
                with self.assertRaises(FileNotFoundError):
                    inline_command_prefilter_paths(root)

    def test_inline_fallback_matches_trigger_module_outputs(self):
        script = inline_resolver_script(EXAMPLE_CALLER.read_text(encoding="utf-8"))
        pull = _pull(head_sha="016017b" + ("0" * 33))
        cases = (
            ("issue_comment", "@sensei please re-scan commit 016017b"),
            ("issue_comment", "@sensei what changed?"),
            ("issue_comment", "@sensei review status"),
            ("issue_comment", "@sensei review pause"),
            ("issue_comment", "@sensei review reenroll"),
            ("issue_comment", "@sensei Review Reenroll"),
            ("issue_comment", "@sensei review continue --rounds 0"),
            ("issue_comment", "@sensei verify"),
            (
                "issue_comment",
                "@sensei dismiss abcd1234abcd1234 --reason accepted",
            ),
            ("issue_comment", "@sensei review continue --rounds 2"),
            ("issue_comment", "@sensei review reenroll trailing"),
            ("issue_comment", "@reviewſensei review pause"),
            ("issue_comment", "@revıewsensei review pause"),
            ("pull_request", ""),
            ("pull_request_review_comment", "@sensei fixed?"),
            ("workflow_dispatch", ""),
        )
        cases += tuple(
            ("issue_comment", f"{separator}@sensei{separator}{suffix}")
            for separator in ("\u00a0", "\u2003", "\u3000")
            for suffix in ("re-scan", "review pause", "what changed?")
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pull_path = root / "pull.json"
            pull_path.write_text(json.dumps(pull), encoding="utf-8")
            aliases = ("@sensei", "@reviewsensei", "@ReviewSensei", "@REVIEWSENSEI")
            for event, body in (
                (event, body.replace("@sensei", alias))
                for event, body in cases
                for alias in aliases
            ):
                with self.subTest(event=event, body=body):
                    module_output = root / f"{event}-module.out"
                    inline_output = root / f"{event}-inline.out"
                    with mock.patch.dict(
                        os.environ, {"GITHUB_OUTPUT": str(module_output)}
                    ):
                        status = trigger_main(
                            [
                                "--event",
                                event,
                                "--comment-body",
                                body,
                                "--pull-json",
                                str(pull_path),
                            ]
                        )
                    self.assertEqual(status, 0)
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-",
                            str(pull_path),
                            event,
                            body,
                        ],
                        input=script,
                        capture_output=True,
                        text=True,
                        check=False,
                        env={**os.environ, "GITHUB_OUTPUT": str(inline_output)},
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(
                        module_output.read_text(encoding="utf-8"),
                        inline_output.read_text(encoding="utf-8"),
                    )

    def test_generated_caller_routes_reenroll_to_the_command_operation(self):
        # The generated caller's inline resolver decides the operation the
        # reusable workflow consumes, so drive it with a reenroll body rather
        # than inferring the value from the prefilter's grammar. reenroll
        # retires durable state, which is why the routing deserves its own pin.
        # Whether the operation is authorized is policy: the reusable workflow
        # reads github.writes from the configuration, so the caller states the
        # operation and nothing about eligibility.
        caller = _tagged_workflow("v5")
        script = inline_resolver_script(caller)
        self.assertIn(
            "      operation: ${{ needs.resolve-trigger.outputs.operation }}\n",
            caller,
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pull_path = root / "pull.json"
            pull_path.write_text(json.dumps(_pull()), encoding="utf-8")
            output_path = root / "reenroll.out"
            result = subprocess.run(
                [
                    sys.executable,
                    "-",
                    str(pull_path),
                    "issue_comment",
                    "@sensei review reenroll",
                ],
                input=script,
                capture_output=True,
                text=True,
                check=False,
                env={**os.environ, "GITHUB_OUTPUT": str(output_path)},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            emitted = output_path.read_text(encoding="utf-8")
        self.assertIn("operation=command\n", emitted)


if __name__ == "__main__":
    unittest.main()
