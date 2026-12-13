import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from installed_accounting_cases import InstalledAccountingChecks
from review_sensei_github.setup import _tagged_workflow

from review_sensei.configuration import parse_configuration_text
from review_sensei.errors import ReviewInputError
from review_sensei.hosted import hosted_plan_outputs, plan_hosted_execution

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_action_pins.py"
_SPEC = importlib.util.spec_from_file_location("check_action_pins", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)
check_action_pins = _MODULE.check_action_pins
check_workflow_text = _MODULE.check_workflow_text


def _run_blocks(text: str) -> list[str]:
    """Return the full contents of every `run: |` block in workflow text."""

    blocks: list[str] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = re.match(r"^(\s*)run:\s*\|(.*)$", line)
        if match is None:
            continue
        indent = len(match.group(1))
        content: list[str] = []
        for candidate in lines[index + 1 :]:
            if not candidate.strip():
                content.append("")
                continue
            if len(candidate) - len(candidate.lstrip()) <= indent:
                break
            content.append(candidate[indent:])
        blocks.append("\n".join(content))
    return blocks


REQUIRED_CHECKS_NEEDS = (
    "needs: [compatibility, quality, schemas, package, npm, linux-standalone, "
    "intel-standalone, native-candidate, candidate-npm, candidate-consumer, "
    "workers, codeql, compatibility-shard, static-quality, coverage-shard, "
    "package-build, package-verify, installed-shard]"
)


def _run_block_containing(text: str, marker: str) -> str:
    matches = [block for block in _run_blocks(text) if marker in block]
    if len(matches) != 1:
        raise AssertionError(f"expected one run block containing {marker!r}")
    return matches[0]


def _install_fallback_region(block: str) -> str:
    """Return the tagged-release fallback body of one PyPI-fallback install step."""

    start = block.index('expected_version="${REVIEW_SENSEI_VERSION#v}"')
    end = block.index('"$python_bin" -m pip install', start)
    return block[start:end]


def _reusable_workflow_text() -> str:
    return (
        Path(__file__).resolve().parents[1]
        / ".github"
        / "workflows"
        / "review-sensei-run.yml"
    ).read_text(encoding="utf-8")


def _job_section(text: str, job_id: str) -> str:
    pattern = rf"^  {re.escape(job_id)}:\n"
    match = re.search(pattern, text, flags=re.M)
    if match is None:
        raise AssertionError(f"job {job_id!r} was not found")
    start = match.start()
    next_job = re.search(r"^  [A-Za-z0-9_-]+:\n", text[match.end() :], flags=re.M)
    end = match.end() + next_job.start() if next_job is not None else len(text)
    return text[start:end]


def _job_ids(text: str) -> list[str]:
    """Return every job id defined under the workflow's `jobs:` mapping."""

    match = re.search(r"^jobs:\n", text, flags=re.M)
    if match is None:
        raise AssertionError("the workflow defines no jobs")
    ids: list[str] = []
    for candidate in text[match.end() :].splitlines():
        if candidate and not candidate.startswith(" "):
            break
        key = re.match(r"^  ([A-Za-z0-9_-]+):$", candidate)
        if key is not None:
            ids.append(key.group(1))
    return ids


def _named_steps(job_text: str) -> list[str]:
    return [
        match.group(1)
        for match in re.finditer(r"^      - name: (.+)$", job_text, flags=re.M)
    ]


def _step_block(job_text: str, name: str) -> str:
    pattern = rf"^      - name: {re.escape(name)}\n"
    match = re.search(pattern, job_text, flags=re.M)
    if match is None:
        raise AssertionError(f"step {name!r} was not found")
    start = match.start()
    next_step = re.search(r"^      - name: ", job_text[match.end() :], flags=re.M)
    end = match.end() + next_step.start() if next_step is not None else len(job_text)
    return job_text[start:end]


def _reusable_group_templates() -> tuple[str, str]:
    groups = [
        line.split("group:", 1)[1].strip()
        for line in _reusable_workflow_text().splitlines()
        if line.strip().startswith("group:")
    ]
    if len(groups) != 4:
        raise AssertionError(
            f"expected 4 concurrency group templates, found {len(groups)}"
        )
    workflow_group, command_group, hosted_provider, local_provider = groups
    if (
        command_group
        != "reviewsensei-provider-review-${{ github.repository }}-${{ needs.authoritative-preflight.outputs.pull_request_number || github.event.pull_request.number || github.run_id }}"
    ):
        raise AssertionError(
            "command group must serialize with the provider review lane"
        )
    if hosted_provider != local_provider:
        raise AssertionError("provider group templates diverged across jobs")
    return workflow_group, hosted_provider


def _gha_truthy(value: object) -> bool:
    return value not in (None, False, "")


class _GhaExprParser:
    def __init__(self, expr: str, values: dict[str, object]) -> None:
        self.tokens = re.findall(
            r"'[^']*'|==|&&|\|\||[()]|[A-Za-z][A-Za-z0-9._-]*", expr
        )
        self.index = 0
        self.values = values

    def peek(self) -> str | None:
        if self.index >= len(self.tokens):
            return None
        return self.tokens[self.index]

    def take(self, expected: str | None = None) -> str:
        token = self.peek()
        if token is None:
            raise AssertionError("unexpected end of GitHub expression")
        if expected is not None and token != expected:
            raise AssertionError(f"expected {expected!r}, found {token!r}")
        self.index += 1
        return token

    def parse(self) -> object:
        value = self.parse_or()
        if self.peek() is not None:
            raise AssertionError(
                f"unparsed GitHub expression tokens: {self.tokens[self.index :]}"
            )
        return value

    def parse_or(self) -> object:
        left = self.parse_and()
        while self.peek() == "||":
            self.take("||")
            right = self.parse_and()
            left = left if _gha_truthy(left) else right
        return left

    def parse_and(self) -> object:
        left = self.parse_eq()
        while self.peek() == "&&":
            self.take("&&")
            right = self.parse_eq()
            left = right if _gha_truthy(left) else left
        return left

    def parse_eq(self) -> object:
        left = self.parse_primary()
        if self.peek() == "==":
            self.take("==")
            return left == self.parse_primary()
        return left

    def parse_primary(self) -> object:
        token = self.peek()
        if token == "(":
            self.take("(")
            value = self.parse_or()
            self.take(")")
            return value
        token = self.take()
        if token.startswith("'") and token.endswith("'"):
            return token[1:-1]
        if token not in self.values:
            raise AssertionError(f"unknown GitHub expression identifier {token!r}")
        return self.values[token]


def _eval_gha_group(template: str, values: dict[str, object]) -> str:
    def repl(match: re.Match[str]) -> str:
        value = _GhaExprParser(match.group(1).strip(), values).parse()
        if value is None or value is False:
            return ""
        return str(value)

    return re.sub(r"\$\{\{\s*(.+?)\s*\}\}", repl, template)


def _group_context(
    *,
    operation: str,
    repository: str,
    event_pull_request: int | str | None,
    run_id: str,
    preflight_pull_request: int | str | None = None,
) -> dict[str, object]:
    return {
        "inputs.operation": operation,
        "github.repository": repository,
        "github.run_id": run_id,
        "github.event.pull_request.number": event_pull_request,
        "needs.authoritative-preflight.outputs.pull_request_number": (
            preflight_pull_request
        ),
    }


def _hosted_workflow_group(
    *,
    operation: str,
    repository: str,
    event_pull_request: int | str | None,
    run_id: str,
) -> str:
    """Evaluate the reusable workflow-level group expression for a trigger."""

    template, _ = _reusable_group_templates()
    return _eval_gha_group(
        template,
        _group_context(
            operation=operation,
            repository=repository,
            event_pull_request=event_pull_request,
            run_id=run_id,
        ),
    )


def _hosted_provider_group(
    *,
    operation: str,
    repository: str,
    preflight_pull_request: int | str | None,
    event_pull_request: int | str | None,
    run_id: str,
) -> str:
    """Evaluate the reusable provider-job group expression for a trigger."""

    _, template = _reusable_group_templates()
    return _eval_gha_group(
        template,
        _group_context(
            operation=operation,
            repository=repository,
            event_pull_request=event_pull_request,
            run_id=run_id,
            preflight_pull_request=preflight_pull_request,
        ),
    )


class ActionPinPolicyTests(InstalledAccountingChecks, unittest.TestCase):
    def test_pinned_actions_with_release_comments_pass(self):
        text = """
        steps:
          - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
          - uses: ./local-action
          - uses: docker://alpine:3.20
        """
        self.assertEqual(check_workflow_text(text), [])

    def test_public_reusable_workflow_uses_the_managed_v5_and_v6_tags(self):
        self.assertEqual(
            check_workflow_text(
                "jobs:\n  call:\n    uses: "
                "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@"
                + "v5\n"
            ),
            [],
        )
        self.assertEqual(
            check_workflow_text(
                "jobs:\n  call:\n    uses: "
                "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@"
                + "v6\n"
            ),
            [],
        )
        violations = check_workflow_text(
            "jobs:\n  call:\n    uses: "
            "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@v4\n"
        )
        self.assertEqual(len(violations), 1)
        self.assertIn("40-character commit SHA", violations[0])
        other_v6 = check_workflow_text("steps:\n  - uses: actions/checkout@v6\n")
        self.assertEqual(len(other_v6), 1)
        self.assertIn("40-character commit SHA", other_v6[0])

    def test_mutable_or_undocumented_actions_are_rejected(self):
        text = """
        steps:
          - uses: actions/checkout@v4
          - uses: actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1
        """
        violations = check_workflow_text(text, source="fixture.yml")
        self.assertEqual(len(violations), 2)
        self.assertIn("40-character commit SHA", violations[0])
        self.assertIn("release tag", violations[1])

    def test_one_action_pinned_to_two_commits_in_a_workflow_is_rejected(self):
        text = """
        steps:
          - uses: github/codeql-action/init@1c5b675653bb5c22dbe9b12b556ec555138e09fd # v4.38.1
          - uses: github/codeql-action/analyze@b96794f015dfd88f77b49b1c93e0fa7110f94c63 # v4.38.0
        """
        violations = check_workflow_text(text, source="ci.yml")
        self.assertEqual(len(violations), 1)
        self.assertIn("one commit pin per workflow", violations[0])
        self.assertIn("1c5b675653bb5c22dbe9b12b556ec555138e09fd", violations[0])
        self.assertIn("b96794f015dfd88f77b49b1c93e0fa7110f94c63", violations[0])

    def test_matching_subpath_pins_are_accepted(self):
        text = """
        steps:
          - uses: github/codeql-action/init@1c5b675653bb5c22dbe9b12b556ec555138e09fd # v4.38.1
          - uses: github/codeql-action/analyze@1c5b675653bb5c22dbe9b12b556ec555138e09fd # v4.38.1
        """
        self.assertEqual(check_workflow_text(text), [])

    def test_one_commit_documented_with_two_tags_is_rejected(self):
        text = """
        steps:
          - uses: github/codeql-action/init@1c5b675653bb5c22dbe9b12b556ec555138e09fd # v4.38.1
          - uses: github/codeql-action/analyze@1c5b675653bb5c22dbe9b12b556ec555138e09fd # v4.37.0
        """
        violations = check_workflow_text(text, source="ci.yml")
        self.assertEqual(len(violations), 1)
        self.assertIn("several release tags", violations[0])

    def test_version_skew_is_scoped_to_a_single_workflow_document(self):
        # The shipped examples deliberately use different checkout versions.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "one.yml").write_text(
                "steps:\n  - uses: actions/checkout@"
                "d23441a48e516b6c34aea4fa41551a30e30af803 # v6\n",
                encoding="utf-8",
            )
            (workflows / "two.yml").write_text(
                "steps:\n  - uses: actions/checkout@"
                "3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n",
                encoding="utf-8",
            )
            self.assertEqual(check_action_pins(root), [])

    def test_repository_scan_is_recursive_and_stable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workflow = root / ".github" / "workflows" / "nested" / "ci.yml"
            workflow.parent.mkdir(parents=True)
            workflow.write_text(
                "jobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            self.assertTrue(check_action_pins(root))

    def test_example_workflow_does_not_interpolate_inputs_inside_run_blocks(self):
        workflow = (
            Path(__file__).resolve().parents[1]
            / "examples"
            / "github-actions"
            / "review-sensei-review.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        run_blocks = _run_blocks(text)
        self.assertTrue(run_blocks)
        self.assertIn("# ReviewSensei setup version: 5", text)
        self.assertIn(
            "malsabbagh/review-sensei/.github/workflows/review-sensei-run.yml@" + "v5",
            text,
        )
        self.assertIn("OLLAMA_API_KEY: ${{ secrets.OLLAMA_API_KEY }}", text)
        self.assertIn("OPENROUTER_API_KEY: ${{ secrets.OPENROUTER_API_KEY }}", text)
        self.assertIn("OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}", text)
        self.assertIn("id-token: write", text)
        # The caller is an invocation-only bridge: every policy decision
        # (drafts, writes, automatic reviews, mentions) belongs to the reusable
        # workflow, so the caller reads no repository variables at all.
        self.assertNotIn("vars.", text)
        self.assertNotIn("github.event.pull_request.draft", text)
        self.assertIn("types: [opened, reopened, synchronize, ready_for_review]", text)
        for block in run_blocks:
            self.assertNotIn("${{ inputs.", block)
        # The dispatch "operation" choice is declared for manual-dispatch
        # parity with the released caller; the resolver output is what the
        # reusable workflow consumes.
        self.assertIn("      operation:\n", text)
        self.assertNotIn("inputs.operation", text)
        for input_name in (
            "pull_request_number",
            "head_repository",
            "source_kind",
            "source_comment_id",
            "source_updated_at",
            "root_comment_id",
        ):
            with self.subTest(input_name=input_name):
                self.assertIn(f"inputs.{input_name}", text)
        self.assertEqual(text.count("review-sensei-run.yml@" + "v5"), 1)
        self.assertIn("resolve-trigger:", text)
        self.assertIn("operation: ${{ needs.resolve-trigger.outputs.operation }}", text)
        self.assertIn("match = rescan.fullmatch(comment_body)", text)
        self.assertNotIn("rescan.search(comment_body)", text)

    def test_generated_review_workflow_routes_comments_read_only(self):
        root = Path(__file__).resolve().parents[1]
        v5_workflow = root / "examples" / "github-actions" / "review-sensei-review.yml"
        text = v5_workflow.read_text(encoding="utf-8")
        # The caller grants no write scope: the broker authorizes every
        # publication, so a widened caller permission can never publish.
        self.assertIn("pull-requests: read", text)
        self.assertIn("issues: read", text)
        self.assertNotIn("pull-requests: write", text)
        self.assertNotIn("issues: write", text)
        self.assertIn("github.event.issue.pull_request", text)
        self.assertIn("github.event.comment.author_association == 'OWNER'", text)
        self.assertIn("github.event.comment.author_association == 'MEMBER'", text)
        self.assertIn("github.event.comment.author_association == 'COLLABORATOR'", text)
        self.assertIn("github.event.comment.user.type != 'Bot'", text)
        self.assertIn(
            "github.event_name == 'issue_comment' && github.event.issue.number",
            text,
        )
        self.assertIn(
            "github.event_name == 'workflow_dispatch' && inputs.pull_request_number",
            text,
        )
        self.assertIn("persist-credentials: false", text)
        self.assertIn(
            "ref: ${{ github.event.repository.default_branch }}",
            text,
        )
        self.assertIn(
            "pull_request_number: ${{ needs.resolve-trigger.outputs.pull_request_number || inputs.pull_request_number }}",
            text,
        )
        self.assertIn("github.event.comment.pull_request_url", text)
        dogfood = (
            root / ".github" / "workflows" / "review-sensei-review.yml"
        ).read_text(encoding="utf-8")
        for read_perm in (
            "contents: read",
            "pull-requests: read",
            "issues: read",
            "checks: read",
            "actions: read",
            "id-token: write",
        ):
            self.assertIn(read_perm, dogfood)
        for write_perm in (
            "contents: write",
            "pull-requests: write",
            "issues: write",
            "checks: write",
            "actions: write",
        ):
            self.assertNotIn(write_perm, dogfood)
        self.assertIn("github.event.issue.pull_request", dogfood)
        self.assertIn("github.event.comment.user.type == 'User'", dogfood)
        self.assertIn(
            'contains(fromJSON(\'["OWNER","MEMBER","COLLABORATOR"]\'), github.event.comment.author_association)',
            dogfood,
        )
        repository_gate = text.find(
            '[[ ! "${REPOSITORY}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]'
        )
        pull_fetch = text.find(
            'gh api --method GET "repos/${REPOSITORY}/pulls/${PULL_REQUEST}"'
        )
        self.assertNotEqual(repository_gate, -1)
        self.assertLess(repository_gate, pull_fetch)
        self.assertIn("::error::repository identity is invalid", text)
        self.assertIn(
            "github.event_name == 'workflow_dispatch' ||",
            text,
        )
        self.assertIn("contains(github.event.comment.body, '@sensei')", text)
        self.assertIn(
            'python - "$pull_json" "$EVENT_NAME" "$COMMENT_BODY"',
            text,
        )
        self.assertIn('event_name == "pull_request_review_comment"', text)
        self.assertIn("PULL_REQUEST_JSON:", text)
        self.assertIn("printf '%s' \"$PULL_REQUEST_JSON\"", text)
        self.assertNotIn(
            "printf '%s' '${{ toJson(github.event.pull_request) }}'",
            text,
        )
        self.assertNotIn(
            "trusted trigger resolver is missing from the default branch", text
        )

    def test_comment_arms_recheck_the_author_without_policy_branches(self):
        """Comment events must pass the mention, association, and bot checks.

        The resolver job condition is the caller's only policy expression: both
        comment arms require the @sensei mention, an OWNER/MEMBER/COLLABORATOR
        association, and a non-bot author, and the invocation job re-applies
        none of them because it has no condition of its own beyond its
        dependency. A future edit cannot widen the caller without either
        widening the resolver's event-shape guard or adding a policy branch
        that this contract forbids.
        """

        root = Path(__file__).resolve().parents[1]
        arm = (
            "      (github.event_name == 'issue_comment' &&\n"
            "      github.event.action == 'created' &&\n"
            "      github.event.issue.pull_request &&\n"
            "      (contains(github.event.comment.body, '@reviewsensei') || contains(github.event.comment.body, '@sensei')) &&\n"
            "      (github.event.comment.author_association == 'OWNER' ||\n"
            "      github.event.comment.author_association == 'MEMBER' ||\n"
            "      github.event.comment.author_association == 'COLLABORATOR') &&\n"
            "      github.event.comment.user.type != 'Bot') ||\n"
        )
        invocation = (
            "  review-or-reply:\n"
            "    # A skipped dependency skips this job, so the event guard above is the\n"
            "    # only guard: the reusable workflow decides eligibility, authorization,\n"
            "    # and whether anything is published.\n"
            "    needs: resolve-trigger\n"
        )
        for relative in ("examples/github-actions/review-sensei-review.yml",):
            with self.subTest(relative=relative):
                text = (root / relative).read_text(encoding="utf-8")
                self.assertIn(arm, text)
                self.assertEqual(text.count(arm), 1)
                self.assertIn(invocation, text)
                self.assertNotIn("vars.", text)

    def test_protection_policy_readback_workflow_is_manual_and_read_only(self):
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "workflows"
            / "protection-policy-readback.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("ruleset_id:", text)
        self.assertIn("tag_ruleset_id:", text)
        self.assertIn("channel_ruleset_id:", text)
        self.assertIn("REVIEWSENSEI_RULESET_READ_TOKEN", text)
        self.assertIn("Validate ruleset read credential scope", text)
        self.assertIn("x-oauth-scopes", text)
        self.assertIn("delete_repo", text)
        self.assertIn("gh api --fail-with-body", text)
        self.assertIn("--readback", text)
        self.assertIn("--tag-readback", text)
        self.assertIn("--channel-readback", text)
        self.assertNotIn("gh api -X", text)
        self.assertNotIn("PATCH", text)
        self.assertNotIn("administration:", text)

    def test_codeql_matrix_is_aggregated_into_required_checks(self):
        workflow = (
            Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        self.assertIn("language: [python, javascript-typescript]", text)
        self.assertIn(REQUIRED_CHECKS_NEEDS, text)
        self.assertIn('require_success "${{ needs.codeql.result }}"', text)

    def test_required_checks_require_every_shard_and_lane_aggregate(self):
        import yaml

        workflow = (
            Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        jobs = yaml.safe_load(text)["jobs"]
        required = jobs["required-checks"]
        self.assertEqual(set(required["needs"]), set(jobs) - {"required-checks"})
        script = required["steps"][0]["run"]
        for name in required["needs"]:
            with self.subTest(job=name):
                self.assertIn(
                    f'require_success "${{{{ needs.{name}.result }}}}"', script
                )
        for aggregate, shards in (
            ("compatibility", "compatibility-shard"),
            ("quality", "coverage-shard"),
            ("package", "installed-shard"),
        ):
            with self.subTest(aggregate=aggregate):
                self.assertIn(shards, jobs[aggregate]["needs"])
                self.assertEqual(jobs[aggregate]["if"], "${{ !cancelled() }}")
                self.assertTrue(
                    any(
                        "scripts/verify_test_shards.py" in step.get("run", "")
                        for step in jobs[aggregate]["steps"]
                    )
                )

    def test_shard_matrices_match_the_counts_their_aggregates_verify(self):
        import shlex

        import yaml

        workflow = (
            Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
        )
        jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
        matrix = jobs["compatibility-shard"]["strategy"]["matrix"]
        excluded = {(item["lane"], item["shard"]) for item in matrix["exclude"]}
        lanes = {item["lane"]: item for item in matrix["include"]}
        self.assertEqual(set(lanes), set(matrix["lane"]))
        expanded = {}
        for lane, item in lanes.items():
            owned = [s for s in matrix["shard"] if (lane, s) not in excluded]
            self.assertEqual(owned, list(range(1, item["shards"] + 1)), lane)
            expanded[(item["os"], item["python-version"])] = item["shards"]
        aggregate = {
            (item["os"], item["python-version"]): item["shards"]
            for item in jobs["compatibility"]["strategy"]["matrix"]["include"]
        }
        self.assertEqual(aggregate, expanded)
        self.assertEqual(
            sorted(expanded),
            sorted(
                [
                    ("ubuntu-latest", "3.11"),
                    ("windows-latest", "3.12"),
                    ("macos-latest", "3.13"),
                    ("ubuntu-latest", "3.14"),
                ]
            ),
        )

        def shard_arguments(job, marker):
            runs = "\n".join(step.get("run", "") for step in jobs[job]["steps"])
            commands = [
                shlex.split(line)
                for line in runs.replace("\\\n", " ").splitlines()
                if marker in line
            ]
            self.assertTrue(commands, job)
            return [command[command.index("--shard") + 1] for command in commands]

        self.assertEqual(
            shard_arguments("compatibility-shard", "scripts/run_checkout_tests.py"),
            ["${{ matrix.shard }}/${{ matrix.shards }}"] * 3,
        )
        for shard_job, aggregate_job, marker in (
            ("coverage-shard", "quality", "scripts/run_checkout_tests.py"),
            ("installed-shard", "package", "scripts/run_installed_test_suites.py"),
        ):
            count = len(jobs[shard_job]["strategy"]["matrix"]["shard"])
            self.assertEqual(
                jobs[shard_job]["strategy"]["matrix"]["shard"],
                list(range(1, count + 1)),
            )
            self.assertEqual(
                shard_arguments(shard_job, marker), [f"${{{{ matrix.shard }}}}/{count}"]
            )
            verify = next(
                shlex.split(line)
                for step in jobs[aggregate_job]["steps"]
                for line in step.get("run", "").splitlines()
                if "scripts/verify_test_shards.py" in line
            )
            self.assertEqual(verify[verify.index("--shards") + 1], str(count))

    def test_codeql_job_is_read_only_and_not_pull_request_target(self):
        workflow = (
            Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        self.assertIn("pull_request:", text)
        self.assertNotIn("pull_request_target", text)
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n")
        codeql_job = text.split("  codeql:\n", 1)[1].split("\n  required-checks:", 1)[0]
        self.assertNotIn("secrets.", codeql_job)
        self.assertNotIn("security-events:", codeql_job)
        self.assertIn("actions: read", codeql_job)
        self.assertIn("contents: read", codeql_job)
        self.assertIn("upload: never", codeql_job)
        codeql_config = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "codeql"
            / "codeql-config.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("deploy/cloudflare", codeql_config)
        self.assertIn("packages/npm/cli", codeql_config)

    def test_ci_proves_findings_gate_on_committed_fixtures(self):
        workflow = (
            Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        self.assertIn("Prove CodeQL findings gate on committed fixtures", text)
        proof = _run_block_containing(text, "tests/fixtures/codeql/seeded-warning")
        self.assertLess(
            proof.index("set +e"),
            proof.index("tests/fixtures/codeql/clean"),
        )
        self.assertLess(
            proof.rindex("set -e"),
            proof.index("failed=0"),
        )
        self.assertIn("clean_status=$?", proof)
        self.assertIn("seeded_status=$?", proof)
        self.assertIn("malformed_status=$?", proof)
        self.assertIn("tests/fixtures/codeql/clean", proof)
        self.assertIn("tests/fixtures/codeql/malformed", proof)
        self.assertIn("clean fixture must pass the findings gate", proof)
        self.assertIn("seeded warning fixture must fail the findings gate", proof)
        self.assertIn("malformed SARIF fixture must fail the findings gate", proof)
        self.assertEqual(proof.count("failed=1"), 3)

    def test_reusable_workflow_runs_the_plan_it_resolves(self):
        text = _reusable_workflow_text()
        # Exactly two optional Actions overrides, mapped into the package
        # resolver once, in the read-only bootstrap plan step.
        self.assertEqual(
            text.count("REVIEWSENSEI_PROVIDER: ${{ vars.REVIEWSENSEI_PROVIDER }}"), 1
        )
        self.assertEqual(
            text.count("REVIEWSENSEI_MODEL: ${{ vars.REVIEWSENSEI_MODEL }}"), 1
        )
        self.assertEqual(text.count("host-plan"), 1)
        self.assertIn(
            '"$RUNNER_TEMP/review-sensei-venv/bin/review-sensei-github" host-plan \\',
            text,
        )
        self.assertIn('--github-output "$GITHUB_OUTPUT"', text)

        # Backend, endpoint, model, credential, and policy are plan outputs.
        # None of them is an input, a variable chain, or an Actions default.
        self.assertIn("needs.bootstrap.outputs.runner_kind == 'hosted'", text)
        self.assertIn("needs.bootstrap.outputs.runner_kind == 'local'", text)
        self.assertEqual(text.count("needs.bootstrap.outputs.writes == 'true'"), 4)
        self.assertIn(
            "inputs.mode == 'manual' || needs.bootstrap.outputs.automatic_reviews == 'true'",
            text,
        )
        self.assertIn(
            "(inputs.operation == 'reply' && needs.bootstrap.outputs.mentions == 'true')",
            text,
        )
        self.assertEqual(
            text.count('--provider "$BACKEND" --base-url "$BASE_URL" --model "$MODEL"'),
            2,
        )
        self.assertEqual(text.count("--format json --exit-semantics operational"), 2)
        self.assertNotIn("inputs.provider", text)
        self.assertNotIn("inputs.model", text)
        for retired in (
            "provider_mode",
            "provider_profile",
            "allow_unqualified_profile",
            "review_sensei_version",
            "stages_dir",
            "categories_dir",
            "upload_artifacts",
            "enable_review",
            "enable_auto_approve",
            "enable_github_writes",
            "enable_mention_replies",
            "enable_learning_proposals",
            "enable_learning_prs",
            "secrets: inherit",
        ):
            with self.subTest(retired=retired):
                self.assertNotIn(retired, text)

        # The lifecycle reads approval/learning policy from the frozen plan.
        self.assertNotIn("publish_args", text)
        self.assertNotIn("auto_approve_args", text)
        self.assertIn('if [[ "$LEARNING" == "disabled" ]]; then', text)
        self.assertIn("review_args+=(--no-learning-proposals)", text)
        self.assertIn('if [[ "$ARTIFACTS" == "diagnostics" ]]; then', text)
        self.assertIn("review_args+=(--recovery-artifact recovery-artifact.json)", text)

        self.assertIn(
            "(github.event_name != 'pull_request' || github.event.pull_request.draft != true)",
            _job_section(text, "bootstrap"),
        )
        self.assertEqual(text.count('review-sensei-github" reply-run \\\n'), 2)
        self.assertEqual(text.count('review-sensei-github" review-run \\\n'), 2)
        self.assertEqual(text.count("--outcome outcome.json"), 2)
        self.assertEqual(
            text.count("--publication-outcome publication-outcome.json"), 2
        )
        self.assertEqual(text.count("recovery-artifact.json"), 6)
        self.assertEqual(text.count("Publish or promote"), 0)
        self.assertEqual(text.count("reply_exit=$?"), 2)
        self.assertEqual(text.count("grep -E '^(replied_and_resolved|"), 2)
        self.assertEqual(
            text.count("mention reply command failed (exit $reply_exit)"), 2
        )
        self.assertEqual(text.count('if [[ "$reply_exit" -ne 0 ]]; then'), 2)
        self.assertEqual(text.count("Verify mention reply completed"), 2)
        self.assertEqual(text.count("always() && inputs.operation == 'reply' &&"), 2)
        self.assertEqual(text.count("steps.reply.outcome != 'success'"), 2)
        # Hold and bootstrap start on the trusted caller's label; three later
        # hosted jobs consume its validated output. Local restart routing adds
        # that label to the unchanged four-label local inference requirement.
        self.assertEqual(
            text.count("runs-on: ${{ inputs.hosted_runner || 'ubuntu-latest' }}"),
            2,
        )
        self.assertEqual(
            text.count("runs-on: ${{ needs.bootstrap.outputs.hosted_runner }}"), 3
        )
        self.assertIn("hosted_runner: ${{ steps.hosted-runner.outputs.label }}", text)
        self.assertIn("HOSTED_RUNNER: ${{ inputs.hosted_runner }}", text)
        self.assertEqual(
            text.count('|| \'["self-hosted","linux","x64","ollama"]\')'), 1
        )

    def test_reusable_workflow_has_no_profile_or_custom_url_surface(self):
        text = _reusable_workflow_text()
        # A caller cannot name a provider profile, a custom endpoint, or an
        # upstream provider: the trusted policy commit and the packaged
        # defaults are the only sources for routing.
        self.assertNotIn("provider_profile", text)
        self.assertNotIn("allow_unqualified_profile", text)
        self.assertNotRegex(
            text.split("jobs:", 1)[0], r"(?m)^      allow_custom_endpoint:"
        )
        self.assertNotIn("OPENROUTER_UPSTREAM_PROVIDER", text)
        self.assertNotIn("resolve-hosted-openrouter", text)
        self.assertNotIn("validate_resolved_hosted_job_model", text)
        self.assertNotIn("--base-url http", text)
        self.assertNotIn("--model qwen", text)
        self.assertNotIn("--model deepseek", text)
        # OpenRouter keeps its credential where the adapter needs it, and no
        # provider credential is ever forwarded to the Worker.
        self.assertIn("OPENROUTER_API_KEY:", text)
        self.assertIn("OPENAI_API_KEY:", text)

    def test_custom_endpoint_permission_is_frozen_plan_authority(self):
        text = _reusable_workflow_text()
        self.assertEqual(
            text.count("ref: ${{ needs.bootstrap.outputs.policy_commit }}"), 3
        )
        inputs = text.split("jobs:", 1)[0]
        self.assertNotRegex(inputs, r"(?m)^      (allow_custom_endpoint|base_url):")
        self.assertIn(
            "allow_custom_endpoint: ${{ steps.plan.outputs.allow_custom_endpoint || 'false' }}",
            text,
        )
        self.assertIn("base_url: ${{ steps.plan.outputs.base_url }}", text)
        for job in ("hosted", "local"):
            section = _job_section(text, job)
            for name in (
                "Validate trusted workflow inputs",
                f"Run {job} review",
                f"Generate and publish {job} mention reply",
            ):
                step = _step_block(section, name)
                self.assertIn("BASE_URL: ${{ needs.bootstrap.outputs.base_url }}", step)
                self.assertIn(
                    "ALLOW_CUSTOM_ENDPOINT: ${{ needs.bootstrap.outputs.allow_custom_endpoint }}",
                    step,
                )
        self.assertEqual(text.count("plan custom endpoint permission is invalid"), 2)
        self.assertEqual(
            text.count("plan custom endpoint permission requires openai-compatible"), 2
        )

    def test_workflow_rejects_custom_endpoint_permission_for_other_backends(self):
        text = _reusable_workflow_text()
        for job in ("hosted", "local"):
            block = _step_block(
                _job_section(text, job), "Validate trusted workflow inputs"
            )
            script = textwrap.dedent(_run_blocks(block)[0])
            script = script.split("python - <<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
            environment = {
                "MODE": "automatic",
                "OPERATION": "review",
                "RUNNER_KIND": job,
                "MODEL": "synthetic-model",
                "BASE_URL": "https://gateway.example/v1",
                "ALLOW_CUSTOM_ENDPOINT": "true",
                "CREDENTIAL_ENV": "OPENAI_API_KEY",
                "CREDENTIAL_REQUIRED": "true",
                "REPOSITORY": "owner/repo",
                "BASE_REF": "main",
                "HEAD_REF": "feature",
                "BASE_SHA": "a" * 40,
                "HEAD_SHA": "b" * 40,
                "HEAD_REPOSITORY": "owner/repo",
            }
            for backend in (
                "openai-compatible",
                "local-ollama",
                "cloud-ollama",
                "openrouter",
            ):
                with self.subTest(job=job, backend=backend):
                    result = subprocess.run(
                        [sys.executable, "-c", script],
                        env={**os.environ, **environment, "BACKEND": backend},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if backend == "openai-compatible":
                        self.assertEqual(result.returncode, 0, result.stderr)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(
                            "plan custom endpoint permission requires openai-compatible",
                            result.stderr,
                        )

    @unittest.skipIf(
        os.name == "nt", "Hosted Linux argument assembly requires POSIX Bash"
    )
    def test_custom_endpoint_flag_reaches_all_linux_workflow_commands(self):
        text = _reusable_workflow_text()
        blocks = [
            b
            for b in _run_blocks(text)
            if "review_args+=(--provider" in b or "reply_args=(--generate" in b
        ]
        self.assertEqual(len(blocks), 4)
        for block in blocks:
            review = "review_args+=(--provider" in block
            name = "review_args" if review else "reply_args"
            # Execute the actual argument assembly only, with no CLI/provider,
            # host publication, broker, GitHub token or filesystem writes.
            marker = "# A skipped committed attempt" if review else "set +e"
            prefix = block[block.index(f"{name}=(") :].split(marker, 1)[0]
            prefix += f'\nprintf "%s\\0" "${{{name}[@]}}"\n'
            for permission in ("false", "true"):
                with self.subTest(review=review, permission=permission):
                    environment = {
                        "RUNNER_KIND": "hosted"
                        if "hosted review requires" in block
                        else "local",
                        "BACKEND": "openai-compatible",
                        "BASE_URL": "https://gateway.example/v1",
                        "MODEL": "synthetic-model",
                        "ALLOW_CUSTOM_ENDPOINT": permission,
                        "CREDENTIAL_REQUIRED": "true",
                        "CREDENTIAL_ENV": "OPENAI_API_KEY",
                        "REPOSITORY": "owner/repo",
                        "REPOSITORY_ID": "1",
                        "PULL_REQUEST": "2",
                        "TITLE_B64": "",
                        "LEARNING": "disabled",
                        "ARTIFACTS": "none",
                        "HEAD_SHA": "",
                        "BASE_SHA": "",
                        "RUNNER_TEMP": "/tmp",
                        "SOURCE_COMMENT_ID": "10",
                        "SOURCE_UPDATED_AT": "2026-10-11T00:00:00Z",
                        "ROOT_COMMENT_ID": "0",
                        "SOURCE_KIND": "issue",
                    }
                    result = subprocess.run(
                        ["bash", "-e", "-c", prefix],
                        env={**os.environ, **environment},
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    args = result.stdout.decode().split("\0")[:-1]
                    self.assertEqual(
                        "--allow-custom-endpoint" in args, permission == "true"
                    )
                    self.assertEqual(
                        args[args.index("--base-url") + 1], environment["BASE_URL"]
                    )
                    self.assertEqual(
                        args[args.index("--api-key-env") + 1], "OPENAI_API_KEY"
                    )

    def test_reusable_workflow_review_lanes_pin_the_versioned_json_artifact(self):
        # The provider lane selects its canonical backend from the resolved
        # plan and writes the versioned JSON document under the operational
        # launcher contract; the publish step consumes that same path.  A
        # future edit of the format value would silently change the artifact
        # contract for callers of the tag-pinned reusable workflow, so the
        # full tuple is pinned here.
        reusable = _reusable_workflow_text()
        lanes = (
            (
                "hosted",
                "Run hosted review",
                "Publish or promote validated review through the broker",
            ),
            (
                "local",
                "Run local review",
                "Publish or promote validated local review and learnings",
            ),
        )
        for job_id, review_step_name, publish_step_name in lanes:
            with self.subTest(job=job_id):
                job = _job_section(reusable, job_id)
                review_step = _step_block(job, review_step_name)
                self.assertIn(
                    '--provider "$BACKEND" --base-url "$BASE_URL" --model "$MODEL"',
                    review_step,
                )
                self.assertIn("--format json", review_step)
                self.assertIn("--exit-semantics operational", review_step)
                self.assertIn("--output review.json", review_step)
                self.assertNotIn(publish_step_name, job)
                self.assertIn('" review-run ', review_step)
                upload_step = _step_block(job, "Upload diagnostics artifact")
                self.assertIn("\n            review.json\n", upload_step)
                self.assertIn(
                    "--checkpoint-evidence-output checkpoint-evidence.json", review_step
                )
                self.assertIn(
                    "--checkpoint-diagnostics-output checkpoint-diagnostics.json",
                    review_step,
                )
                self.assertIn(
                    "needs.bootstrap.outputs.artifacts == 'diagnostics'", upload_step
                )
                self.assertIn("steps.provider-review.outcome == 'failure'", upload_step)
                self.assertIn(
                    "hashFiles('checkpoint-evidence.json') != ''", upload_step
                )
                self.assertIn("\n            checkpoint-evidence.json\n", upload_step)
                self.assertIn(
                    "\n            checkpoint-diagnostics.json\n", upload_step
                )

    def test_reusable_workflow_reply_status_parsing_is_identical_across_provider_jobs(
        self,
    ):
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "workflows"
            / "review-sensei-run.yml"
        ).read_text(encoding="utf-8")
        reply_blocks = [
            block.strip() for block in workflow.split('reply_status="$(grep -E')[1:]
        ]
        self.assertEqual(len(reply_blocks), 2)
        first = reply_blocks[0].split('" | tail -n 1 || true)"')[0]
        for block in reply_blocks[1:]:
            other = block.split('" | tail -n 1 || true)"')[0]
            self.assertEqual(other, first)
        pull_request_env = (
            "PULL_REQUEST: ${{ inputs.pull_request_number || "
            "github.event.pull_request.number || github.event.issue.number }}"
        )
        expected_permissions = (
            "    permissions:\n"
            "      contents: read\n"
            "      pull-requests: read\n"
            "      issues: read\n"
            "      id-token: write\n"
        )
        for job_id in ("hosted", "local"):
            job = _job_section(workflow, job_id)
            # The review process owns cleanup and ordinary publication. The
            # remaining publication and head-check shell steps are recovery-only.
            self.assertEqual(job.count(pull_request_env), 2)
            self.assertNotIn("release-reservation", job)
            review = _step_block(
                job, "Run hosted review" if job_id == "hosted" else "Run local review"
            )
            self.assertIn('" review-run ', review)
            self.assertIn('kill -TERM "$review_pid"', review)
        for job_id in ("hosted", "local"):
            job = _job_section(workflow, job_id)
            self.assertIn(expected_permissions, job)
            reply_name = next(
                name
                for name in _named_steps(job)
                if name.startswith("Generate and publish") and "mention reply" in name
            )
            reply = _step_block(job, reply_name)
            self.assertIn("GITHUB_TOKEN: ${{ github.token }}", reply)
            # Approval finalization inside `github reply` re-reads the
            # persisted eligibility of the review published for this head, so
            # the reply step never carries a caller-supplied approval boolean.
            self.assertNotIn("AUTO_APPROVE", reply)
            self.assertNotIn("auto_approve_args", reply)
            self.assertNotIn("--enable-auto-approve", reply)
            self.assertNotIn("--no-auto-approve", reply)
            self.assertIn('review-sensei-github" reply-run \\', reply)
            self.assertIn("reply_exit=$?", reply)
            self.assertIn("grep -E '^(replied_and_resolved|", reply)
            self.assertIn("Verify mention reply completed", job)
            self.assertNotIn("- name: Finalize", reply)
            self.assertNotIn("review-sensei github review", reply)
        self.assertNotIn("- name: Finalize", workflow)
        self.assertNotIn("- name: Promote", workflow)
        # Each provider job publishes through exactly one promotion step.
        self.assertEqual(
            workflow.count("Publish or promote validated review through the broker"),
            0,
        )
        self.assertEqual(
            workflow.count("Publish or promote validated local review and learnings"),
            0,
        )

    def test_reusable_prepare_diff_binds_immutable_heads_and_reply_groups(self):
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "workflows"
            / "review-sensei-run.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        for lane, name in (
            ("hosted", "Run hosted review"),
            ("local", "Run local review"),
        ):
            step = _step_block(_job_section(text, lane), name)
            self.assertIn("HEAD_SHA: ${{ inputs.head_sha }}", step)
            self.assertIn("BASE_SHA: ${{ inputs.base_sha }}", step)
            self.assertIn('--policy-commit "$POLICY_COMMIT"', step)
            self.assertNotIn('" prepare-diff ', step)
            self.assertNotIn("--diff pr.patch", step)
        self.assertIn(
            "github.event.pull_request.number || github.run_id",
            text,
        )
        # Concurrency keys are evaluated before validation jobs run, so they
        # must not interpolate the caller-controlled PR number input.
        group_lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip().startswith("group:")
        ]
        self.assertTrue(group_lines)
        for line in group_lines:
            self.assertNotIn("inputs.pull_request_number", line)
        self.assertNotIn(
            '--base-ref "$BASE_REF" --head-ref "$HEAD_REF"'
            "\n            --head-repository",
            text,
        )

    def test_reusable_concurrency_is_pr_scoped_for_reviews_and_run_scoped_for_replies(
        self,
    ):
        """Review cancellation and reply isolation must be explicit in YAML.

        Workflow-level concurrency cannot consume the validated PR output, so
        pull-request events use their host PR number there. The provider jobs
        additionally join manual reviews by the authoritative preflight
        number. Both provider jobs must use the same expression: the planned
        runner kind is an execution detail, not a concurrency partition.
        """

        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "workflows"
            / "review-sensei-run.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        group_lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip().startswith("group:")
        ]
        self.assertEqual(len(group_lines), 4)

        top_level, command, hosted, local = group_lines
        self.assertEqual(
            command,
            "group: reviewsensei-provider-review-${{ github.repository }}-${{ needs.authoritative-preflight.outputs.pull_request_number || github.event.pull_request.number || github.run_id }}",
        )
        review_selector = "inputs.operation == 'review'"
        reply_selector = "inputs.operation == 'review' && ("
        self.assertIn(review_selector, top_level)
        self.assertIn(reply_selector, top_level)
        self.assertIn("github.event.pull_request.number", top_level)
        # A pull_request_review_comment reply must not fall back to the PR
        # number; doing so would replace an earlier reply for that PR.
        self.assertTrue(
            top_level.endswith(
                "${{ inputs.operation == 'review' && (github.event.pull_request.number || github.run_id) || github.run_id }}"
            )
        )

        expected_provider_group = "group: reviewsensei-provider-review-${{ github.repository }}-${{ needs.authoritative-preflight.outputs.pull_request_number || github.event.pull_request.number || github.run_id }}"
        # The hosted and local jobs intentionally share the provider review slot.
        self.assertEqual(hosted, expected_provider_group)
        self.assertEqual(local, expected_provider_group)
        hosted_job = _job_section(text, "hosted")
        local_job = _job_section(text, "local")
        cancel_expr = "cancel-in-progress: false"
        for job in (hosted_job, local_job):
            self.assertEqual(
                [
                    line.strip()
                    for line in job.splitlines()
                    if "cancel-in-progress:" in line
                ],
                [cancel_expr],
            )
        self.assertNotIn("runner_kind", hosted)
        self.assertNotIn("runner_kind", local)
        self.assertNotIn("bootstrap", hosted)
        self.assertNotIn("bootstrap", local)
        self.assertIn(
            "Reviews, reassessments and commands share the authoritative PR slot.",
            text,
        )

        cancel_lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip().startswith("cancel-in-progress:")
        ]
        # Exactly one cancellation policy per block: latest-wins applies to
        # reviews, while replies always retain their unique run-id group.
        self.assertEqual(
            cancel_lines,
            [
                "cancel-in-progress: ${{ inputs.operation == 'review' && github.event.pull_request.number != null }}",
                "cancel-in-progress: false",
                "cancel-in-progress: false",
                "cancel-in-progress: false",
            ],
        )

    def test_reusable_workflow_preflights_authoritative_identity_and_gates_operations(
        self,
    ):
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "workflows"
            / "review-sensei-run.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        self.assertIn("if: needs.bootstrap.outputs.writes == 'true'", text)
        self.assertIn(
            "base_sha: ${{ steps.fetch-pr.outputs.base_sha }}",
            text,
        )
        self.assertIn(
            "repository id must be a positive decimal integer",
            text,
        )
        preflight = _job_section(text, "authoritative-preflight")
        self.assertIn(
            "Live preflight belongs to the selected metered lifecycle.", preflight
        )
        self.assertNotIn("gh api", preflight)
        self.assertNotIn("curl ", preflight)
        self.assertIn(
            "authoritative pull-request title output could not be decoded",
            text,
        )
        # A policy that does not authorize writes performs no host operation at
        # all: the preflight is skipped before any API request. A review or
        # reply then runs only when its operation is still selected by the
        # plan's github policy.
        gate = (
            "((inputs.operation == 'review' && (inputs.mode == 'manual' || "
            "needs.bootstrap.outputs.automatic_reviews == 'true')) || "
            "(inputs.operation == 'reply' && "
            "needs.bootstrap.outputs.mentions == 'true'))"
        )
        self.assertEqual(" ".join(text.split()).count(gate), 2)
        # Recovery regenerates its exact diff but cannot enter either inference
        # step. Normal review/reply operation gates stay explicit.
        self.assertEqual(text.count("if: inputs.operation == 'review'\n"), 2)
        self.assertEqual(
            text.count(
                "if: inputs.operation == 'review' && !inputs.recover_publication\n"
            ),
            0,
        )
        self.assertEqual(
            text.count(
                "if: inputs.operation == 'review' && inputs.recover_publication\n"
            ),
            0,
        )
        self.assertEqual(text.count("if: inputs.operation == 'reply'\n"), 2)
        # Command operations are never selected by the plan's review policy:
        # maintainer commands keep their own authorization.
        command = _job_section(text, "command")
        self.assertIn("inputs.operation == 'command'", command)
        self.assertIn("needs.bootstrap.outputs.writes == 'true'", command)
        self.assertNotIn("automatic_reviews", command)
        self.assertIn(
            "reviewsensei-provider-review-${{ github.repository }}-${{ needs.authoritative-preflight.outputs.pull_request_number || github.event.pull_request.number || github.run_id }}",
            command,
        )
        self.assertIn(
            'review-sensei-github" command-run',
            command,
        )
        self.assertIn("PULL_REQUEST: ${{ inputs.pull_request_number }}", command)
        self.assertIn("REVIEW_SENSEI_WORKFLOW_REF: ${{ job.workflow_ref }}", command)
        self.assertIn('--source-comment-id "$SOURCE_COMMENT_ID"', command)
        # The session-comment mutation is broker-authorized; GITHUB_TOKEN must
        # keep no write scope for the command job.
        self.assertNotIn("issues: write", command)
        self.assertNotIn("pull-requests: write", command)
        self.assertIn("id-token: write", command)
        validator = _job_section(text, "bootstrap")
        # The command branch is reached for every command operation, whether or
        # not the selected policy authorizes writes, so a caller cannot route
        # command payloads through the workflow while the consuming job is
        # skipped.
        self.assertNotIn("ENABLE_GITHUB_WRITES", validator)
        self.assertIn("command)", validator)
        self.assertIn(
            "command operations require an authorized human maintainer", validator
        )
        self.assertNotIn("command operations require enable_github_writes", validator)
        self.assertIn(
            'comment_body_bytes="$(printf \'%s\' "$COMMENT_BODY" | LC_ALL=C wc -c)"',
            validator,
        )
        self.assertNotIn("${#COMMENT_BODY}", validator)
        self.assertIn(
            "command operations require an explicit pull_request_number input",
            validator,
        )
        # An omitted actor type must not satisfy the maintainer gate, so the
        # input carries no default.
        self.assertIn("comment_actor_type:\n", text)
        self.assertNotIn("default: User\n", text)
        # A stale or fabricated head SHA must fail the live-PR preflight before
        # the mutation is attempted.
        self.assertIn(
            "needs: [bootstrap, authoritative-preflight, restart_hold]", command
        )
        preflight = _job_section(text, "authoritative-preflight")
        self.assertNotIn("gh api", preflight)
        self.assertIn('--policy-commit "$POLICY_COMMIT"', command)
        self.assertIn("ref: ${{ needs.bootstrap.outputs.policy_commit }}", command)
        self.assertIn("needs: bootstrap", preflight)

    def test_command_metadata_token_is_scoped_to_application_step(self):
        command = _job_section(_reusable_workflow_text(), "command")
        permissions = re.search(
            r"(?m)^    permissions:\n((?:      [^\n]+\n)+)", command
        )
        self.assertIsNotNone(permissions)
        self.assertEqual(
            permissions.group(1),
            "      contents: read\n      pull-requests: read\n      id-token: write\n",
        )
        step = command.split(
            "      - name: Apply broker-attested maintainer command\n", 1
        )[1]
        self.assertIn("          GITHUB_TOKEN: ${{ github.token }}\n", step)
        self.assertEqual(command.count("GITHUB_TOKEN:"), 1)
        self.assertNotIn("GH_TOKEN:", command)
        self.assertNotIn("GITHUB_TOKEN:", command.split("    steps:\n", 1)[0])
        self.assertIn('review-sensei-github" command-run', step)
        self.assertIn('--policy-commit "$POLICY_COMMIT"', step)
        self.assertNotIn("curl ", step)
        self.assertNotIn("--session-attestation", step)
        self.assertNotIn("--oidc-token", step)
        self.assertNotIn('--oidc-token "$GITHUB_TOKEN"', step)

    def test_hosted_review_invocations_supply_the_broker_attested_session_ledger(
        self,
    ):
        # A default setup-v5 installation selects merge-focused, which needs a
        # trusted session ledger for admission. Every hosted `github review`
        # invocation supplies the broker-attested ledger, so a fresh
        # installation completes reviews instead of skipping for a missing
        # ledger. The local-CLI path without a ledger is the operator
        # diagnostics case documented in docs/diagnostics.md and ADR 0055.
        text = _reusable_workflow_text()
        sites: set[tuple[str, str]] = set()
        for job_id in _job_ids(text):
            job = _job_section(text, job_id)
            for name in _named_steps(job):
                for run in _run_blocks(_step_block(job, name)):
                    if 'review-sensei-github" review-run \\' not in run:
                        continue
                    sites.add((job_id, name))
                    self.assertIn("--github-session-ledger", run)
        # Pin the exact (job, step) invocation sites instead of a bare count,
        # so a new or split job fails here by name while a future job added
        # elsewhere is still swept by the loop above.
        self.assertEqual(
            sites,
            {
                ("hosted", "Run hosted review"),
                ("local", "Run local review"),
            },
        )

    def test_hosted_analysis_emits_the_transaction_artifacts_publication_reads(
        self,
    ):
        # Operator modes need the identity-bound transaction ledger and its
        # trusted artifacts, so each analysis lane reserves the transaction
        # through the broker-attested comment ledger and writes the
        # configuration and admission documents its own publication re-reads.
        # Without them the lane hands off with `identity-bound transaction
        # required` and exits 1 instead of reviewing.
        text = _reusable_workflow_text()
        sites: set[tuple[str, str]] = set()
        for job_id in _job_ids(text):
            job = _job_section(text, job_id)
            for name in _named_steps(job):
                step = _step_block(job, name)
                invocations = [
                    run
                    for run in _run_blocks(step)
                    if "--transaction --github-session-ledger" in run
                ]
                if not invocations:
                    continue
                sites.add((job_id, name))
                # The hosted ledger scopes its comment marker to the numeric
                # repository id, so the step must map the input it consumes.
                self.assertIn("REPOSITORY_ID: ${{ inputs.repository_id }}", step)
                for run in invocations:
                    self.assertIn('--repository-id "$REPOSITORY_ID"', run)
                    self.assertIn(
                        "--configuration-context-output configuration-context.json",
                        run,
                    )
                    self.assertIn(
                        "--admission-context-output admission-context.json", run
                    )
        self.assertEqual(
            sites,
            {
                ("hosted", "Run hosted review"),
                ("local", "Run local review"),
            },
        )

    def test_hosted_publication_uses_in_process_contexts_and_outputs_diagnostics(self):
        text = _reusable_workflow_text()
        for lane, name in (
            ("hosted", "Run hosted review"),
            ("local", "Run local review"),
        ):
            step = _step_block(_job_section(text, lane), name)
            self.assertIn('" review-run ', step)
            self.assertNotIn("--result review.json", step)
            self.assertNotIn("--configuration-context configuration-context.json", step)
            self.assertIn(
                "--configuration-context-output configuration-context.json", step
            )
            self.assertIn("--admission-context-output admission-context.json", step)

    def test_publication_reads_operations_with_existing_metadata_token(self):
        text = _reusable_workflow_text()
        for lane, name in (
            ("hosted", "Run hosted review"),
            ("local", "Run local review"),
        ):
            job = _job_section(text, lane)
            step = _step_block(job, name)
            self.assertIn("GITHUB_TOKEN: ${{ github.token }}", step)
            self.assertIn("issues: read", job)
            self.assertNotIn("issues: write", job)
            self.assertNotIn("pull-requests: write", job)
            self.assertIn("--github-session-ledger", step)

    def test_reusable_workflow_owns_no_policy_markdown_or_budget_logic(self):
        # The workflow owns events, runners, jobs, concurrency, permissions,
        # secret injection, and installation. The engine owns model defaults,
        # review-mode resolution, budget arithmetic, blocker classification,
        # Markdown assembly, and approval eligibility — so no CLI invocation
        # passes a review-mode, stage, or category override and no budget job
        # or ceiling is admitted. The engine's `reviews` decision is still
        # mapped to the flag that states it; that translation is not a policy
        # decision the workflow makes.
        text = _reusable_workflow_text()
        for flag in ("--review-mode", "--stages-dir", "--categories-dir"):
            self.assertNotIn(flag, text)
        for token in (
            "inputs.review_mode",
            "budget-admission",
            "budget_admission",
            "max_rounds",
            "remaining_rounds",
            "--enable-replenish",
        ):
            self.assertNotIn(token, text)
        # The retired-variable report names the old path settings; nothing
        # executable may still read them.
        for run in _run_blocks(text):
            self.assertNotIn("STAGES_DIR", run)
            self.assertNotIn("CATEGORIES_DIR", run)
        for token in ("STAGES_DIR", "CATEGORIES_DIR"):
            for line in text.splitlines():
                if token in line:
                    self.assertIn(
                        f"REVIEWSENSEI_{token}: ${{{{ vars.REVIEWSENSEI_{token} }}}}",
                        line,
                    )
        self.assertIn("--format json --exit-semantics operational", text)
        # The one remaining behavior translation reads the plan's resolved
        # `reviews` value; nothing here re-derives a default from the event.
        self.assertNotIn("merge-focused", text)
        self.assertNotIn("advisory", text)

    def test_ci_restores_strict_branch_coverage_and_bounds_workflow_identity(self):
        import shlex

        import yaml

        root = Path(__file__).resolve().parents[1]
        ci_text = (root / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        workflow_text = (
            root / ".github" / "workflows" / "review-sensei-run.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("--fail-under=80", ci_text)
        self.assertNotIn("--fail-under=75", ci_text)
        jobs = yaml.safe_load(ci_text)["jobs"]
        shard_coverage = next(
            step
            for step in jobs["coverage-shard"]["steps"]
            if step.get("name") == "Branch coverage"
        )
        commands = [
            shlex.split(line) for line in shard_coverage["run"].splitlines() if line
        ]
        command = next(c for c in commands if "scripts/run_checkout_tests.py" in c)
        self.assertIn("--coverage", command)
        self.assertEqual(command[command.index("--workers") + 1], "4")
        coverage_costs = command[command.index("--costs") + 1]
        self.assertEqual(
            coverage_costs,
            "tests/fixtures/checkout-class-seconds-coverage.json",
        )
        self.assertFalse(shard_coverage.get("continue-on-error", False))
        self.assertEqual(shard_coverage["env"], {"COVERAGE_CORE": "sysmon"})
        # Branch data is measured and reported by the same interpreter.
        for job in ("coverage-shard", "quality"):
            setup = next(
                step
                for step in jobs[job]["steps"]
                if "actions/setup-python@" in step.get("uses", "")
            )
            self.assertEqual(setup["with"]["python-version"], "3.14", job)
        self.assertIn(
            ("ubuntu-latest", "3.11"),
            [
                (item["os"], item["python-version"])
                for item in jobs["compatibility-shard"]["strategy"]["matrix"]["include"]
            ],
        )
        coverage = next(
            step
            for step in jobs["quality"]["steps"]
            if step.get("name") == "Branch coverage"
        )
        commands = [shlex.split(line) for line in coverage["run"].splitlines() if line]
        self.assertTrue(any("scripts/verify_test_shards.py" in c for c in commands))
        self.assertTrue(any(c[2:4] == ["coverage", "combine"] for c in commands))
        self.assertTrue(any("--fail-under=80" in c for c in commands))
        self.assertFalse(coverage.get("continue-on-error", False))
        windows = next(
            step
            for step in jobs["compatibility-shard"]["steps"]
            if step.get("if") == "runner.os == 'Windows'"
        )
        windows_command = shlex.split(windows["run"])
        windows_costs = windows_command[windows_command.index("--costs") + 1]
        self.assertNotEqual(windows_costs, coverage_costs)
        self.assertTrue((root / windows_costs).is_file())
        self.assertNotIn("--coverage", windows_command)
        self.assertEqual(windows_command[windows_command.index("--workers") + 1], "4")
        self.assertFalse(windows.get("continue-on-error", False))
        lifecycle = (
            root
            / "packages/python/review-sensei-github/src/review_sensei_github/review_run.py"
        ).read_text(encoding="utf-8")
        self.assertIn('len(title.encode("utf-8")) > 256', lifecycle)
        self.assertIn('"$BASE_REF" == *--*', workflow_text)
        self.assertIn('"$BASE_REF" == *-', workflow_text)
        self.assertIn('"--" not in value', workflow_text)
        self.assertIn('not value.endswith("-")', workflow_text)

    def test_validate_provider_mode_rejects_cross_backend_model_slugs(self):
        from review_sensei.provider_config import validate_hosted_workflow_model

        with self.assertRaisesRegex(
            ReviewInputError, "must not use vendor/model openrouter slug"
        ):
            validate_hosted_workflow_model(
                provider_mode="cloud-ollama",
                workflow_mode="automatic",
                model="deepseek/deepseek-v4.1-flash",
            )

    def test_provider_jobs_run_the_planned_runner_kind(self):
        # The plan's runner requirement selects the job, and only one provider
        # job can run for one plan. The infrastructure label never picks
        # the inference route: a repository cannot promote its own pull request onto the
        # hosted path or pin an unapproved backend.
        workflow_text = _reusable_workflow_text()
        hosted = _job_section(workflow_text, "hosted")
        local = _job_section(workflow_text, "local")
        self.assertIn("needs.bootstrap.outputs.runner_kind == 'hosted'", hosted)
        self.assertIn("needs.bootstrap.outputs.runner_kind == 'local'", local)
        self.assertIn("runs-on: ${{ needs.bootstrap.outputs.hosted_runner }}", hosted)
        self.assertIn('|| \'["self-hosted","linux","x64","ollama"]\')', local)
        self.assertIn("needs.bootstrap.outputs.hosted_runner)", local)
        self.assertNotIn("inputs.provider_mode", workflow_text)
        self.assertNotIn("inputs.provider", workflow_text)
        # Each job re-checks the plan it was selected by, so a mismatch fails
        # closed instead of running a backend on the wrong runner.
        self.assertIn("hosted job received a non-hosted plan", hosted)
        self.assertIn("local job received a non-local plan", local)

    def test_workflow_hard_codes_no_model_endpoint_or_provider_defaults(self):
        # Model defaults, endpoints, and upstream routing are package
        # decisions. The workflow carries no fallback chain, no backend
        # default, and no provider-specific endpoint; it passes the exact plan
        # through and nothing else.
        workflow_text = _reusable_workflow_text()
        for token in (
            "OLLAMA_MODEL",
            "OLLAMA_BASE_URL",
            "HOSTED_REVIEWSENSEI_MODEL",
            "BACKEND_DEFAULT",
            "REVIEWSENSEI_UPSTREAM_PROVIDER",
            "deepseek",
            "qwen3.5",
            "ollama.com",
            "11434",
            "openrouter.ai",
            "localhost",
        ):
            self.assertNotIn(token, workflow_text)
        self.assertIn(
            '--provider "$BACKEND" --base-url "$BASE_URL" --model "$MODEL"',
            workflow_text,
        )
        # The retired model/backend variables may only be named by the
        # retired-variable report; nothing executable reads them.
        for token in ("REVIEWSENSEI_PROVIDER_MODE", "REVIEWSENSEI_CLOUD_MODEL"):
            for line in workflow_text.splitlines():
                if token in line:
                    self.assertIn(
                        f"{token}: ${{{{ vars.{token} }}}}",
                        line,
                    )

    def test_provider_jobs_scope_exactly_the_named_credential(self):
        # Only the three allowlisted key variables are declared, all optional,
        # and exactly the plan's named credential is materialized — and only
        # when the plan says the selected backend requires one. A backend that
        # requires no credential receives nothing, and a credential's presence
        # never authorizes writes or inference.
        workflow_text = _reusable_workflow_text()
        declaration = workflow_text.split("secrets:", 1)[1].split("concurrency:", 1)[0]
        self.assertNotIn("inherit:", declaration)
        self.assertEqual(
            re.findall(r"^      ([A-Z][A-Z0-9_]*):$", declaration, re.M),
            ["OLLAMA_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY"],
        )
        for name in ("OLLAMA_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY"):
            self.assertIn(f"{name}:\n", workflow_text)
            # Declared once and scoped by each provider job's one credential
            # step; no other path can read a secret.
            self.assertEqual(workflow_text.count(f"secrets.{name}"), 2)
        declaration = _reusable_workflow_text().split("secrets:", 1)[1]
        self.assertEqual(declaration.count("required: false"), 3)
        self.assertEqual(
            workflow_text.count("Scope the selected backend credential"), 2
        )
        self.assertEqual(workflow_text.count('--api-key-env "$CREDENTIAL_ENV"'), 4)
        self.assertIn("no credential never receives one implicitly", workflow_text)

    def test_bootstrap_job_is_read_only_and_resolves_one_plan(self):
        # The bootstrap phase resolves hosted policy and the runner requirement
        # from a trusted release of the package over a read-only checkout of
        # the trusted policy commit. It installs nothing from the pull request
        # and executes no repository script; its single plan is the one every
        # provider job consumes.
        workflow_text = _reusable_workflow_text()
        job = _job_section(workflow_text, "bootstrap")
        self.assertIn("permissions:\n      contents: read", job)
        self.assertNotIn("secrets.", job)
        self.assertNotIn("id-token", job)
        self.assertNotIn("actions/upload-artifact@", job)
        self.assertIn("path: trusted-policy", job)
        self.assertIn("persist-credentials: false", job)
        self.assertIn("ref: ${{ github.event.repository.default_branch }}", job)
        self.assertNotIn("github.event.pull_request.head", job)
        # Exactly the two optional Actions overrides are mapped, once, and only
        # in the plan step. The retired-variable report names old variables but
        # reads none of them as configuration.
        plan_step = _step_block(job, "Resolve the hosted plan")
        self.assertEqual(plan_step.count("${{ vars.REVIEWSENSEI_"), 2)
        self.assertIn(
            "REVIEWSENSEI_PROVIDER: ${{ vars.REVIEWSENSEI_PROVIDER }}", plan_step
        )
        self.assertIn("REVIEWSENSEI_MODEL: ${{ vars.REVIEWSENSEI_MODEL }}", plan_step)
        self.assertIn("working-directory: trusted-policy", plan_step)
        self.assertIn("id: plan", plan_step)
        self.assertIn("host-plan", plan_step)
        self.assertIn('--github-output "$GITHUB_OUTPUT"', plan_step)
        report_step = _step_block(job, "Report retired repository variables")
        self.assertNotIn(">>", report_step)
        self.assertNotIn("GITHUB_OUTPUT", report_step)
        self.assertIn("retired_environment_remedies", report_step)
        # The bootstrap plan channel mirrors the package's plan contract
        # exactly, so a new plan output cannot appear here without the package
        # changing too.

        plan_outputs = {
            name
            for name, _ in hosted_plan_outputs(
                plan_hosted_execution(
                    parse_configuration_text("schema: 1\n", root=Path("/tmp")),
                    environ={},
                )
            )
        }
        declared = set(re.findall(r"^      ([a-z_]+): \$\{\{ steps\.plan", job, re.M))
        self.assertEqual(declared, plan_outputs)
        identity = set(
            re.findall(
                r"^      ([a-z_]+): \$\{\{ steps\.(?:release-identity|policy)",
                job,
                re.M,
            )
        )
        self.assertEqual(
            identity,
            {
                "package_version",
                "github_package_version",
                "workflow_commit",
                "policy_commit",
            },
        )
        # Every output a provider job consumes is one bootstrap declared.
        consumed = {
            match
            for match in re.findall(
                r"needs\.bootstrap\.outputs\.([a-z_]+)", workflow_text
            )
        }
        infrastructure = set(
            re.findall(r"^      ([a-z_]+): \$\{\{ steps\.hosted-runner", job, re.M)
        )
        self.assertEqual(infrastructure, {"hosted_runner"})
        self.assertLessEqual(consumed, declared | identity | infrastructure)
        self.assertIn("git init --bare", job)
        self.assertIn("importlib.metadata.version", job)
        self.assertIn("pip check", job)

    def test_dogfood_caller_matches_generated_setup_template(self):
        from review_sensei_github.setup import _prepared_recovery_workflow

        repo_root = Path(__file__).resolve().parents[1]
        dogfood = (
            repo_root / ".github" / "workflows" / "review-sensei-review.yml"
        ).read_text(encoding="utf-8")
        example = (
            repo_root / "examples" / "github-actions" / "review-sensei-review.yml"
        ).read_text(encoding="utf-8")
        self.assertEqual(example, _prepared_recovery_workflow("v5"))
        self.assertEqual(example, _tagged_workflow("v5"))
        self.assertIn("# ReviewSensei setup version: 5", dogfood)
        self.assertIn("# ReviewSensei new-install channel: v6", dogfood)
        self.assertEqual(
            dogfood.count(
                "uses: malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@v6"
            ),
            1,
        )
        self.assertIn("id-token: write", dogfood)
        self.assertIn("github.event.pull_request.head.repo.fork == false", dogfood)
        self.assertIn(
            "github.event.pull_request.head.repo.full_name == github.repository",
            dogfood,
        )
        for secret in ("OLLAMA_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY"):
            self.assertIn(f"{secret}: ${{{{ secrets.{secret} }}}}", dogfood)
        self.assertNotIn("vars.", dogfood)
        self.assertNotIn("secrets: inherit", dogfood)

    def test_bootstrap_validator_refuses_unknown_operations_and_unsafe_refs(self):
        root = Path(__file__).resolve().parents[1]
        workflow_text = (
            root / ".github" / "workflows" / "review-sensei-run.yml"
        ).read_text(encoding="utf-8")
        block = _run_block_containing(
            workflow_text, "operation must be review, reply, or command"
        )
        self.assertIn('case "$OPERATION" in', block)
        self.assertIn("review|reply|command", block)
        self.assertIn("automatic|manual", block)
        self.assertIn('"$BASE_REF" == *--*', block)
        self.assertIn('"$BASE_REF" == *-', block)
        self.assertIn('"$HEAD_REF" == *--*', block)
        self.assertIn('"$HEAD_REF" == *-', block)
        self.assertIn('"$HEAD_REF" == -*', block)
        # The provider-mode input no longer exists: the validator rejects
        # unknown operations instead of normalizing a mode.
        self.assertNotIn("provider_mode", workflow_text)
        self.assertNotIn("PROVIDER_MODE", block)

    def test_local_provider_validation_uses_the_same_safe_ref_rules(self):
        root = Path(__file__).resolve().parents[1]
        workflow_text = (
            root / ".github" / "workflows" / "review-sensei-run.yml"
        ).read_text(encoding="utf-8")
        block = _run_block_containing(
            workflow_text, "local job received a non-local plan"
        )
        block = block.split("python - <<'PY'\n", 1)[1]
        block = textwrap.dedent(re.split(r"\n\s*PY\s*\n?$", block, maxsplit=1)[0])
        environment = {
            "MODE": "manual",
            "OPERATION": "reply",
            "RUNNER_KIND": "local",
            "BACKEND": "local-ollama",
            "MODEL": "qwen3.5:4b",
            "BASE_URL": "http://127.0.0.1:11434",
            "CREDENTIAL_ENV": "OLLAMA_API_KEY",
            "CREDENTIAL_REQUIRED": "false",
            "ALLOW_CUSTOM_ENDPOINT": "false",
            "REPOSITORY": "owner/repo",
            "HEAD_REF": "",
            "HEAD_REPOSITORY": "",
            "BASE_SHA": "",
            "HEAD_SHA": "",
        }
        for value in ("main--branch", "main-"):
            with self.subTest(value=value):
                result = subprocess.run(
                    ["python3", "-c", block],
                    env={**os.environ, **environment, "BASE_REF": value},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
        for mismatch in ("hosted", "", "local "):
            with self.subTest(runner_kind=mismatch):
                result = subprocess.run(
                    ["python3", "-c", block],
                    env={
                        **os.environ,
                        **environment,
                        "BASE_REF": "main",
                        "RUNNER_KIND": mismatch,
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
        valid = subprocess.run(
            ["python3", "-c", block],
            env={**os.environ, **environment, "BASE_REF": "main-feature"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(valid.returncode, 0, valid.stderr)
        for permission, backend in (
            ("", "local-ollama"),
            ("yes", "openai-compatible"),
            ("true", "openrouter"),
            ("true", "local-ollama"),
        ):
            with self.subTest(permission=permission, backend=backend):
                result = subprocess.run(
                    ["python3", "-c", block],
                    env={
                        **os.environ,
                        **environment,
                        "BASE_REF": "main-feature",
                        "ALLOW_CUSTOM_ENDPOINT": permission,
                        "BACKEND": backend,
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("custom endpoint permission", result.stderr)
        # Both provider jobs share one validator body: only the plan check may
        # differ, so a ref rule tightened for one runner cannot drift.
        hosted = _run_block_containing(
            workflow_text, "hosted job received a non-hosted plan"
        )
        hosted = hosted.split("python - <<'PY'\n", 1)[1]
        hosted = textwrap.dedent(re.split(r"\n\s*PY\s*\n?$", hosted, maxsplit=1)[0])
        self.assertEqual(hosted.replace("hosted", "local"), block)

    def test_metered_lifecycle_caps_and_forwards_the_authoritative_title(self):
        from unittest.mock import patch
        from urllib.parse import urlsplit

        from review_sensei_github import review_run

        from tests.fake_github_http import json_response
        from tests.test_review_run import EntryFixture

        for title, accepted in (
            ("x" * 256, True),
            ("x" * 257, False),
            ("é" * 128, True),
            ("é" * 129, False),
            (None, False),
            (17, False),
            ("--help", True),
        ):
            with (
                self.subTest(title=title, accepted=accepted),
                tempfile.TemporaryDirectory() as directory,
            ):
                fixture = EntryFixture(directory)
                external = fixture.external

                def current_pull(request, timeout):
                    response = external(request, timeout)
                    if urlsplit(request.full_url).path == "/repos/owner/repo/pulls/7":
                        document = json.loads(response.read(524288))
                        document["title"] = title
                        return json_response(document)
                    return response

                fixture.external = current_pull
                with patch.object(
                    review_run, "engine_main", wraps=review_run.engine_main
                ) as engine:
                    status = fixture.invoke()
                self.assertEqual(status, 0 if accepted else 1, fixture.error)
                self.assertEqual(fixture.provider_calls, 1 if accepted else 0)
                if accepted:
                    engine.assert_called_once()
                    arguments = engine.call_args.args[0]
                    self.assertIn("--title=" + title, arguments)
                else:
                    engine.assert_not_called()
                    self.assertIn("256-byte bound", fixture.error)
                    self.assertIsNone(fixture.comment)
                    self.assertFalse(
                        any(
                            path.endswith("/github/token")
                            for _, _, path in fixture.trace
                        )
                    )

    def test_metered_lifecycle_rejects_foreign_or_fork_heads_before_broker_entry(self):
        from urllib.parse import urlsplit

        from tests.fake_github_http import json_response
        from tests.test_review_run import EntryFixture

        for repository, fork in (
            ("owner/repo", True),
            ("other/repo", False),
            ("owner/repo", None),
        ):
            with (
                self.subTest(repository=repository, fork=fork),
                tempfile.TemporaryDirectory() as directory,
            ):
                fixture = EntryFixture(directory)
                external = fixture.external

                def current_pull(request, timeout):
                    response = external(request, timeout)
                    if urlsplit(request.full_url).path == "/repos/owner/repo/pulls/7":
                        document = json.loads(response.read(524288))
                        document["head"]["repo"].update(full_name=repository, fork=fork)
                        return json_response(document)
                    return response

                fixture.external = current_pull
                self.assertEqual(fixture.invoke(), 1, fixture.error)
                self.assertEqual(fixture.provider_calls, 0)
                self.assertIsNone(fixture.comment)
                self.assertIn("live reviewed base or head conflicts", fixture.error)
                self.assertFalse(
                    any(path.endswith("/github/token") for _, _, path in fixture.trace)
                )

    def test_reusable_workflow_requires_registry_core_and_pins_hosted_fallback(self):
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "workflows"
            / "review-sensei-run.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        self.assertEqual(
            text.count("Install ReviewSensei package (PyPI first, GitHub fallback)"),
            4,
        )
        self.assertNotIn("Install ReviewSensei and validate hosted model", text)
        # The release identity is resolved once, from the workflow commit the
        # run actually executes, and every install step consumes that one
        # identity instead of re-deriving it.
        self.assertEqual(
            text.count("REVIEW_SENSEI_WORKFLOW_REF: ${{ job.workflow_ref }}"), 6
        )
        self.assertEqual(
            text.count("REVIEW_SENSEI_WORKFLOW_SHA: ${{ job.workflow_sha }}"), 6
        )
        release = _run_block_containing(text, "must run from a public git tag")
        self.assertIn("@refs/tags/[A-Za-z0-9]", release)
        self.assertIn("git init --bare", release)
        self.assertIn("fetch --depth=1", release)
        self.assertIn('cat-file -t "$REVIEW_SENSEI_WORKFLOW_SHA"', release)
        self.assertIn('if [[ "$object_type" == "tag" ]]; then', release)
        self.assertIn('rev-parse "${REVIEW_SENSEI_WORKFLOW_SHA}^{commit}"', release)
        self.assertIn('elif [[ "$object_type" == "commit" ]]; then', release)
        self.assertIn(
            "The ReviewSensei workflow SHA is not a commit or an annotated tag.",
            release,
        )
        self.assertIn('show "$workflow_commit:pyproject.toml"', release)
        self.assertIn("does not declare an exact released version", release)
        self.assertIn('echo "package_version=$package_version"', release)
        self.assertIn("refusing the GitHub fallback", text)
        self.assertEqual(text.count("core source fallback is disabled."), 4)
        self.assertNotIn("No matching distribution found for review-sensei==", text)
        self.assertIn(
            '"review-sensei==$expected_version"',
            text,
        )
        self.assertNotIn("dogfood_ref", text)
        self.assertNotIn("refs/pull/", text)
        self.assertIn("installing the verified ReviewSensei workflow commit", text)
        self.assertNotIn(
            "git ls-remote https://github.com/malsabbagh/review-sensei.git", text
        )
        self.assertIn('importlib.metadata.version("review-sensei")', text)
        self.assertIn('"$python_bin" -m pip check', text)
        # No install path may fall back to a branch, a pull-request ref, or
        # `latest`: the exact released version is the only pin.
        self.assertNotIn("review-sensei.git@main", text)
        self.assertNotIn("pip install --upgrade review-sensei", text)
        install_blocks = [
            block
            for block in _run_blocks(text)
            if "REVIEW_SENSEI_WORKFLOW_COMMIT" in block
        ]
        self.assertEqual(len(install_blocks), 4)
        for block in install_blocks:
            with self.subTest(block=block[:40]):
                self.assertLess(
                    block.index('"review-sensei==$expected_version"'),
                    block.index(
                        '"git+https://github.com/malsabbagh/review-sensei.git@$REVIEW_SENSEI_WORKFLOW_COMMIT#subdirectory=packages/python/review-sensei-github"'
                    ),
                )
                self.assertNotIn(
                    '"git+https://github.com/malsabbagh/review-sensei.git@$REVIEW_SENSEI_WORKFLOW_COMMIT"',
                    block,
                )
        # Exact version validation is shared by all four install steps.
        regions = [_install_fallback_region(block) for block in install_blocks]
        self.assertEqual(len(set(regions)), 1)
        region = regions[0]
        # Both identity inputs are re-validated by every install step, so a
        # malformed plan output can never reach pip.
        self.assertIn('expected_version="${REVIEW_SENSEI_VERSION#v}"', region)
        self.assertIn(
            'if [[ ! "$expected_version" =~ ^[0-9]+\\.[0-9]+\\.[0-9]+$ ]]; then',
            region,
        )
        self.assertIn(
            'if [[ ! "$REVIEW_SENSEI_WORKFLOW_COMMIT" =~ ^[a-f0-9]{40}$ ]]; then',
            region,
        )

    def test_setup_v4_run_name_matches_worker_template(self):
        from review_sensei_github.setup import _resolve_trigger_workflow

        root = Path(__file__).resolve().parents[1]
        python_line = next(
            line
            for line in _resolve_trigger_workflow("v5").splitlines()
            if line.startswith("run-name:")
        )
        worker_source = (
            (root / "deploy" / "cloudflare" / "src" / "setup-content.ts")
            .read_text(encoding="utf-8")
            .split("function resolveTriggerWorkflowTemplate(", 1)[1]
        )
        marker = 'run-name: "ReviewSensei @@{{ github.event_name == '
        start = worker_source.index(marker)
        end = worker_source.index('"', start + len('run-name: "'))
        worker_line = worker_source[start : end + 1].replace("@@{{", "${{")
        self.assertEqual(python_line, worker_line)

    def test_run_name_quotes_hash_so_yaml_does_not_comment_it_out(self):
        quoted = (
            "run-name: \"ReviewSensei ${{ github.event_name == 'pull_request' && "
            "format('PR #{0}', github.event.pull_request.number) || "
            "github.event_name == 'pull_request_review_comment' && "
            "format('PR #{0} inline comment ({1})', github.event.pull_request.number, "
            "github.event.comment.user.type == 'Bot' && 'bot skipped' || format('@{0}', github.actor)) || "
            "github.event_name == 'issue_comment' && "
            "(github.event.issue.pull_request && format('PR #{0} comment ({1})', github.event.issue.number, "
            "github.event.comment.user.type == 'Bot' && 'bot skipped' || format('@{0}', github.actor)) || "
            "format('issue #{0} comment (skipped)', github.event.issue.number)) || "
            "inputs.pull_request_number && format('PR #{0} manual', inputs.pull_request_number) || 'manual' }}\""
        )
        root = Path(__file__).resolve().parents[1]
        for relative in ("examples/github-actions/review-sensei-review.yml",):
            with self.subTest(relative=relative):
                text = (root / relative).read_text(encoding="utf-8")
                self.assertIn(quoted, text)
                run_name_lines = [
                    line for line in text.splitlines() if line.startswith("run-name:")
                ]
                self.assertEqual(run_name_lines, [quoted])

    def test_generated_dispatch_is_review_only(self):
        text = (
            Path(__file__).resolve().parents[1]
            / "examples"
            / "github-actions"
            / "review-sensei-review.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("options: [review]", text)
        self.assertNotIn("options: [review, reply]", text)

    def test_ci_runs_fixture_evaluation_without_live_or_secret_flags(self):
        workflow = (
            Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        self.assertIn("scripts/validate_evaluation_corpus.py", text)
        self.assertIn("--mode fixture", text)
        self.assertIn("evaluation/v1/corpus.json", text)
        self.assertNotIn("--allow-live-model", text)
        self.assertNotIn("--allow-data-egress", text)
        self.assertNotIn("OLLAMA_API_KEY", text)

    def test_ci_npm_pack_disables_lifecycle_scripts(self):
        workflow = (
            Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
        )
        self.assertIn(
            "npm pack --ignore-scripts --dry-run --json packages/npm/cli",
            workflow.read_text(encoding="utf-8"),
        )

    def test_public_npm_restores_posix_artifact_modes(self):
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "workflows"
            / "publish-npm.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        self.assertIn("Restore POSIX executable modes", text)
        self.assertIn(
            'mapfile -t payloads < <(find "$root" -type f -name review-sensei -print)',
            text,
        )
        self.assertIn('chmod u=rwx,go=rx "${payloads[0]}"', text)

    def test_active_workflow_jobs_use_recognized_github_hosted_runners(self):
        workflow_root = Path(__file__).resolve().parents[1] / ".github" / "workflows"
        workflow_paths = sorted(workflow_root.glob("*.yml"))
        github_hosted_runs_on = (
            re.compile(r"^runs-on: ubuntu-latest$"),
            re.compile(r"^runs-on: macos-15-intel$"),
            re.compile(r"^runs-on: \$\{\{ matrix\.os \}\}$"),
        )
        ollama_self_hosted = re.compile(
            r"^runs-on: \[self-hosted, linux, x64, ollama\]$"
        )
        self.assertTrue(workflow_paths)
        for workflow in workflow_paths:
            with self.subTest(workflow=workflow.name):
                lines = workflow.read_text(encoding="utf-8").splitlines()
                runs_on_lines = [
                    line.strip()
                    for line in lines
                    if line.strip().startswith("runs-on:")
                ]
                if not runs_on_lines:
                    # Caller workflows delegate runner selection to reusable workflows.
                    self.assertTrue(
                        [line for line in lines if line.strip().startswith("uses:")]
                    )
                    continue
                self.assertTrue(runs_on_lines)
                for line in runs_on_lines:
                    self.assertNotIn("ENABLE_UBICLOUD_HOSTED", line)
                    self.assertNotIn("ubicloud-standard-2", line)
                    if workflow.name == "review-sensei-v6.yml":
                        self.assertTrue(
                            line
                            == "runs-on: ${{ inputs.hosted_runner || 'ubuntu-latest' }}"
                            or line
                            == 'runs-on: ${{ fromJSON(needs.plan.outputs.runner_kind == \'local\' && \'["self-hosted","linux","x64","ollama"]\' || format(\'"{0}"\', needs.plan.outputs.hosted_runner || \'ubuntu-latest\')) }}',
                            msg=f"{workflow.name} has unrecognized runner: {line}",
                        )
                        if "needs.plan.outputs." in line:
                            self.assertIn("    needs: plan", lines)
                        continue
                    if workflow.name == "review-sensei-run.yml":
                        self.assertTrue(
                            line
                            == "runs-on: ${{ inputs.hosted_runner || 'ubuntu-latest' }}"
                            or line
                            == "runs-on: ${{ needs.bootstrap.outputs.hosted_runner }}"
                            or line
                            == 'runs-on: ${{ fromJSON(inputs.controlled_restart_hosted_version != \'\' && format(\'["self-hosted","linux","x64","ollama","{0}"]\', needs.bootstrap.outputs.hosted_runner) || \'["self-hosted","linux","x64","ollama"]\') }}'
                            or ollama_self_hosted.match(line),
                            msg=f"{workflow.name} has unrecognized runner: {line}",
                        )
                        continue
                    self.assertTrue(
                        any(pattern.match(line) for pattern in github_hosted_runs_on),
                        msg=f"{workflow.name} has unrecognized runner: {line}",
                    )

    def test_package_job_records_digests_and_runs_packaged_dist_safe_tests(self):
        workflow = (
            Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        self.assertIn("sha256sum dist/*.tar.gz dist/*.whl", text)
        self.assertIn("REVIEWSENSEI_DIST_SAFE_LANE=1", text)
        self.assertIn('REVIEWSENSEI_CHECKOUT_ROOT="$GITHUB_WORKSPACE"', text)
        self.assertIn("pip install dist/*.whl", text)
        self.assertIn(
            '-I "$GITHUB_WORKSPACE/scripts/run_installed_test_suites.py"', text
        )
        self.assertIn('--start-directory "$suite/dist_safe" --workers 4', text)
        self.assertIn("--split-module test_quarantine_contract.py", text)
        self.assertEqual(
            re.findall(r"--reviewed-local-hook ([a-z_]+)", text),
            [
                "test_approval_lifecycle_contract",
                "test_controlled_restart_contract",
                "test_default_human_inventory_contract",
                "test_native_group_contract",
                "test_provider_common_flow_contract",
                "test_quarantine_contract",
            ],
        )
        self.assertIn("tests/fixtures/installed-unit-seconds.json", text)
        self.assertIn('unittest discover -s "$suite/downstream" -v', text)
        self.assertNotIn(
            'unittest discover -s "$GITHUB_WORKSPACE/tests" -v',
            text,
        )
        blocks = [
            block
            for block in _run_blocks(text)
            if "REVIEWSENSEI_DIST_SAFE_LANE" in block
        ]
        self.assertEqual(len(blocks), 2)
        for block in blocks:
            self.assertNotIn("requirements/ci.txt", block)
            self.assertIn('suite="$GITHUB_WORKSPACE/tests"', block)
            self.assertNotIn("tar -xzf", block)
        installed = _run_block_containing(text, "run_installed_test_suites.py")
        self.assertEqual(
            installed.strip().splitlines()[0], "sha256sum -c dist/SHA256SUMS"
        )

    def test_installed_suite_runner_preserves_wrappers_fixtures_and_failures(self):
        runner = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "run_installed_test_suites.py"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            suite = root / "suite"
            suite.mkdir()
            (suite / "test_a.py").write_text(
                textwrap.dedent(
                    """\
                    import socket
                    import unittest
                    from unittest.mock import patch

                    active = False
                    ready = False
                    calls = 0

                    def setUpModule():
                        global ready
                        ready = True

                    class Wrapped(unittest.TestSuite):
                        def run(self, result, debug=False):
                            global active
                            active = True
                            try:
                                with patch.object(socket.socket, "connect", side_effect=RuntimeError("blocked")):
                                    return super().run(result, debug)
                            finally:
                                active = False

                    def load_tests(loader, tests, pattern):
                        global calls
                        calls += 1
                        if calls != 1 or pattern != "test*.py":
                            raise AssertionError("load_tests changed")
                        return Wrapped(tests)

                    class Tests(unittest.TestCase):
                        def test_wrapper_and_module_fixture(self):
                            self.assertTrue(active and ready)
                            with socket.socket() as sock:
                                with self.assertRaisesRegex(RuntimeError, "blocked"):
                                    sock.connect(("127.0.0.1", 1))

                    class Skipped(unittest.TestCase):
                        @classmethod
                        def setUpClass(cls):
                            raise unittest.SkipTest("fixture skipped")
                        def test_skipped(self):
                            raise AssertionError("unreachable")
                    """
                ),
                encoding="utf-8",
            )
            (suite / "test_b.py").write_text(
                "import os, unittest\n"
                "class Tests(unittest.TestCase):\n"
                "    def test_condition(self):\n"
                "        self.assertNotEqual(os.environ.get('SHARD_TEST_FAIL'), '1')\n",
                encoding="utf-8",
            )
            (suite / "test_c.py").write_text(
                "import unittest\n"
                "def setUpModule(): raise unittest.SkipTest('module skipped')\n"
                "class Tests(unittest.TestCase):\n"
                "    def test_one(self): pass\n"
                "    def test_two(self): pass\n",
                encoding="utf-8",
            )
            report = root / "report.json"
            command = [
                sys.executable,
                "-I",
                str(runner),
                "--start-directory",
                str(suite),
                "--workers",
                "2",
                "--split-module",
                "test_a.py",
                "--report",
                str(report),
            ]
            environment = dict(os.environ)
            environment.pop("SHARD_TEST_FAIL", None)
            completed = subprocess.run(
                command,
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                completed.returncode, 0, completed.stdout + completed.stderr
            )
            self.assertIn("test_wrapper_and_module_fixture", completed.stderr)
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertTrue(data["complete"])
            self.assertEqual(data["discovered"], 5)
            # The custom outer wrapper remains one whole scheduling unit.
            self.assertEqual(data["units"], 3)
            self.assertEqual(sum(worker["started"] for worker in data["workers"]), 2)
            self.assertEqual(
                sum(worker["fixture_skipped"] for worker in data["workers"]), 3
            )
            self.assertEqual(
                sum(worker["skip_events"] for worker in data["workers"]), 2
            )
            environment["SHARD_TEST_FAIL"] = "1"
            failed = subprocess.run(
                command,
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("FAIL: test_condition", failed.stderr)
            self.assertFalse(json.loads(report.read_text(encoding="utf-8"))["complete"])

    def test_installed_suite_splits_only_at_fixture_boundaries_and_uses_costs(self):
        runner = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "run_installed_test_suites.py"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            suite = root / "suite"
            suite.mkdir()
            for label in ("a", "b", "c"):
                source = f"""\
import os, pathlib, unittest
ready = False
def setUpModule():
    global ready
    ready = True
    with (pathlib.Path(os.environ['SHARD_EVIDENCE_DIR']) / '{label}-setup').open('x') as out:
        out.write(str(os.getpid()))
class First(unittest.TestCase):
    def test_first(self):
        self.assertTrue(ready)
        (pathlib.Path(os.environ['SHARD_EVIDENCE_DIR']) / '{label}-first').write_text(str(os.getpid()))
"""
                if label == "a":
                    source += """\
class Second(unittest.TestCase):
    def test_second(self):
        self.assertTrue(ready)
        (pathlib.Path(os.environ['SHARD_EVIDENCE_DIR']) / 'a-second').write_text(str(os.getpid()))
"""
                (suite / f"support_{label}.py").write_text(source, encoding="utf-8")
            (suite / "test_split.py").write_text(
                textwrap.dedent(
                    """\
                    import os, pathlib, unittest
                    from support_a import First as A1, Second as A2
                    from support_b import First as B
                    from support_c import First as C
                    class Wrapped(unittest.TestSuite):
                        def run(self, result, debug=False):
                            (pathlib.Path(os.environ['SHARD_EVIDENCE_DIR']) / 'wrapped').write_text(str(os.getpid()))
                            return super().run(result, debug)
                    def load_tests(loader, tests, pattern):
                        if pattern != 'test*.py': raise AssertionError('wrong pattern')
                        first = loader.loadTestsFromTestCase(A1)
                        if os.environ.get('SHARD_NESTED_WRAPPER') == '1': first = Wrapped(first)
                        if os.environ.get('SHARD_NESTED_WRAPPER') == '2':
                            original = first.run
                            def custom_run(result, debug=False):
                                (pathlib.Path(os.environ['SHARD_EVIDENCE_DIR']) / 'wrapped').write_text(str(os.getpid()))
                                return original(result, debug)
                            first.run = custom_run
                        return unittest.TestSuite([
                            first,
                            loader.loadTestsFromTestCase(A2),
                            loader.loadTestsFromTestCase(B),
                            loader.loadTestsFromTestCase(C),
                        ])
                    """
                ),
                encoding="utf-8",
            )
            costs = root / "costs.json"
            report = root / "report.json"
            command = [
                sys.executable,
                "-I",
                str(runner),
                "--start-directory",
                str(suite),
                "--workers",
                "2",
                "--split-module",
                "test_split.py",
                "--costs",
                str(costs),
                "--report",
                str(report),
            ]
            prefix = "test_split.py::support_"
            for iteration, weights in enumerate(((10, 2, 1), (1, 10, 2))):
                costs.write_text(
                    json.dumps(
                        {
                            prefix + label: weight
                            for label, weight in zip("abc", weights)
                        }
                    ),
                    encoding="utf-8",
                )
                evidence = root / f"evidence-{iteration}"
                evidence.mkdir()
                environment = dict(os.environ, SHARD_EVIDENCE_DIR=str(evidence))
                environment.pop("SHARD_NESTED_WRAPPER", None)
                result = subprocess.run(
                    command,
                    cwd=root,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                data = json.loads(report.read_text(encoding="utf-8"))
                self.assertTrue(data["complete"])
                self.assertEqual((data["discovered"], data["units"]), (4, 3))
                self.assertEqual(data["uncosted_units"], [])
                self.assertEqual(data["unused_costs"], [])
                pids = {
                    name: (evidence / name).read_text()
                    for name in (
                        "a-setup",
                        "a-first",
                        "a-second",
                        "b-setup",
                        "b-first",
                        "c-setup",
                        "c-first",
                    )
                }
                self.assertEqual(pids["a-setup"], pids["a-first"])
                self.assertEqual(pids["a-setup"], pids["a-second"])
                self.assertEqual(pids["b-setup"], pids["b-first"])
                self.assertEqual(pids["c-setup"], pids["c-first"])
                # Hook discovery executes the original suite once in the parent.
                self.assertEqual(len(data["workers"]), 1)
                self.assertEqual(pids["a-first"], pids["b-first"])
                self.assertEqual(pids["a-first"], pids["c-first"])
            for mode in ("1", "2"):
                evidence = root / f"evidence-nested-{mode}"
                evidence.mkdir()
                environment = dict(
                    os.environ,
                    SHARD_EVIDENCE_DIR=str(evidence),
                    SHARD_NESTED_WRAPPER=mode,
                )
                result = subprocess.run(
                    command,
                    cwd=root,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                data = json.loads(report.read_text(encoding="utf-8"))
                self.assertEqual(data["units"], 1)
                self.assertEqual(data["uncosted_units"], ["test_split.py"])
                self.assertEqual(
                    (evidence / "wrapped").read_text(),
                    (evidence / "a-first").read_text(),
                )
                self.assertEqual(
                    (evidence / "a-first").read_text(),
                    (evidence / "b-first").read_text(),
                )
            costs.write_text('{"invalid": NaN}', encoding="utf-8")
            invalid = subprocess.run(
                command, cwd=root, capture_output=True, text=True, timeout=30
            )
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn("finite nonnegative weights", invalid.stderr)
            self.assertNotIn("installed worker", invalid.stdout)

    def test_installed_suite_runner_rejects_unfinished_tests(self):
        runner = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "run_installed_test_suites.py"
        )
        cases = {
            "missing stop": "        return result\n",
            "wrong stop": (
                "        class Other(unittest.TestCase):\n"
                "            def test_other(self): pass\n"
                "        result.stopTest(Other('test_other'))\n"
                "        return result\n"
            ),
        }
        for label, end_of_run in cases.items():
            with self.subTest(label=label):
                self._assert_installed_suite_rejects_unfinished(runner, end_of_run)

    def _assert_installed_suite_rejects_unfinished(self, runner, end_of_run):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            suite = root / "suite"
            suite.mkdir()
            (suite / "test_unfinished.py").write_text(
                "import unittest\n"
                "class Unfinished(unittest.TestCase):\n"
                "    def run(self, result):\n"
                "        result.startTest(self)\n"
                + end_of_run
                + "    def test_never_run(self): self.fail('body was not run')\n",
                encoding="utf-8",
            )
            report = root / "report.json"
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(runner),
                    "--start-directory",
                    str(suite),
                    "--workers",
                    "1",
                    "--report",
                    str(report),
                ],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn(
                "did not account for its exact test inventory", completed.stderr
            )
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertFalse(data["complete"])
            self.assertFalse(data["workers"][0]["execution_complete"])

    def test_installed_suite_runner_accepts_proxy_class_fixture_skip(self):
        runner = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "run_installed_test_suites.py"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            suite = root / "suite"
            suite.mkdir()
            (suite / "test_proxy.py").write_text(
                "import unittest\n"
                "class Fixture(unittest.TestCase):\n"
                "    @classmethod\n"
                "    def setUpClass(cls): raise unittest.SkipTest('fixture skipped')\n"
                "class ProxyCase(unittest.TestCase):\n"
                "    @property\n"
                "    def __class__(self): return Fixture\n"
                "    def test_skipped(self): self.fail('unreachable')\n"
                "def load_tests(loader, tests, pattern):\n"
                "    return unittest.TestSuite([ProxyCase('test_skipped')])\n",
                encoding="utf-8",
            )
            baseline = subprocess.run(
                [sys.executable, "-I", "-m", "unittest", "discover", "-s", str(suite)],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(baseline.returncode, 0, baseline.stderr)
            report = root / "report.json"
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(runner),
                    "--start-directory",
                    str(suite),
                    "--workers",
                    "1",
                    "--report",
                    str(report),
                ],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("fixture skipped", completed.stderr)
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertTrue(data["complete"])
            self.assertEqual(data["discovered"], 1)
            self.assertEqual(data["workers"][0]["started"], 0)
            self.assertEqual(data["workers"][0]["fixture_skipped"], 1)

    def test_installed_suite_runner_rejects_omitted_tests(self):
        runner = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "run_installed_test_suites.py"
        )
        with tempfile.TemporaryDirectory() as temporary:
            suite = Path(temporary) / "suite"
            suite.mkdir()
            (suite / "test_omitted.py").write_text(
                "import unittest\n"
                "class Omit(unittest.TestSuite):\n"
                "    def run(self, result, debug=False): return result\n"
                "def load_tests(loader, tests, pattern): return Omit(tests)\n"
                "class Tests(unittest.TestCase):\n"
                "    def test_never_run(self): pass\n",
                encoding="utf-8",
            )
            completed = subprocess.run(
                [sys.executable, "-I", str(runner), "--start-directory", str(suite)],
                cwd=temporary,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn(
                "did not account for its exact test inventory", completed.stderr
            )

    def test_installed_suite_class_skip_cannot_mask_another_class_omission(self):
        runner = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "run_installed_test_suites.py"
        )
        with tempfile.TemporaryDirectory() as temporary:
            suite = Path(temporary) / "suite"
            suite.mkdir()
            (suite / "test_skip_and_omit.py").write_text(
                "import unittest\n"
                "class Skipped(unittest.TestCase):\n"
                "    @classmethod\n"
                "    def setUpClass(cls): raise unittest.SkipTest('class skipped')\n"
                "    def test_skipped(self): pass\n"
                "class Omitted(unittest.TestCase):\n"
                "    def test_omitted(self): pass\n"
                "class Incomplete(unittest.TestSuite):\n"
                "    def run(self, result, debug=False):\n"
                "        self._tests[0](result)\n"
                "        return result\n"
                "def load_tests(loader, tests, pattern):\n"
                "    return Incomplete([loader.loadTestsFromTestCase(Skipped), loader.loadTestsFromTestCase(Omitted)])\n",
                encoding="utf-8",
            )
            completed = subprocess.run(
                [sys.executable, "-I", str(runner), "--start-directory", str(suite)],
                cwd=temporary,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("class skipped", completed.stderr)
            self.assertIn(
                "did not account for its exact test inventory", completed.stderr
            )

    def test_installed_suite_runner_rejects_worker_without_report(self):
        runner = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "run_installed_test_suites.py"
        )
        with tempfile.TemporaryDirectory() as temporary:
            suite = Path(temporary) / "suite"
            suite.mkdir()
            report = Path(temporary) / "report.json"
            (suite / "test_exit.py").write_text(
                "import os, unittest\n"
                "class Tests(unittest.TestCase):\n"
                "    def test_exit(self): os._exit(0)\n",
                encoding="utf-8",
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(runner),
                    "--start-directory",
                    str(suite),
                    "--report",
                    str(report),
                ],
                cwd=temporary,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("Worker 1:", completed.stderr)
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertFalse(data["complete"])
            self.assertFalse(data["workers"][0]["execution_complete"])

    def test_installed_suite_runner_rejects_shared_fixture_scope_before_workers(self):
        runner = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "run_installed_test_suites.py"
        )
        with tempfile.TemporaryDirectory() as temporary:
            suite = Path(temporary) / "suite"
            suite.mkdir()
            (suite / "support.py").write_text(
                "import unittest\nclass Shared(unittest.TestCase):\n    def test_shared(self): pass\n",
                encoding="utf-8",
            )
            for name in ("test_a.py", "test_b.py"):
                (suite / name).write_text(
                    "from support import Shared\n", encoding="utf-8"
                )
            completed = subprocess.run(
                [sys.executable, "-I", str(runner), "--start-directory", str(suite)],
                cwd=temporary,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn(
                "fixture scope spans multiple discovered modules", completed.stderr
            )
            self.assertNotIn("installed worker", completed.stdout)

    def test_installed_suite_hook_preserves_repeated_fixture_blocks(self):
        runner = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "run_installed_test_suites.py"
        )
        with tempfile.TemporaryDirectory() as temporary:
            suite = Path(temporary) / "suite"
            suite.mkdir()
            (suite / "test_blocks.py").write_text(
                "import unittest\n"
                "class A(unittest.TestCase):\n    def test_a(self): pass\n"
                "class B(unittest.TestCase):\n    def test_b(self): pass\n"
                "def load_tests(loader, tests, pattern):\n"
                "    return unittest.TestSuite([A('test_a'), B('test_b'), A('test_a')])\n",
                encoding="utf-8",
            )
            completed = subprocess.run(
                [sys.executable, "-I", str(runner), "--start-directory", str(suite)],
                cwd=temporary,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("Ran 3 tests", completed.stderr)

    def test_downstream_canary_is_operator_gated_and_excluded_from_required_checks(
        self,
    ):
        root = Path(__file__).resolve().parents[1]
        canary = (root / ".github" / "workflows" / "downstream-canary.yml").read_text(
            encoding="utf-8"
        )
        ci = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", canary)
        self.assertNotIn("pull_request:", canary)
        self.assertIn("environment: downstream-canary", canary)
        self.assertIn("contents: read", canary)
        self.assertNotIn("OLLAMA_API_KEY", canary)
        self.assertNotIn("secrets:", canary)
        self.assertIn("Required checks", ci)
        self.assertIn(REQUIRED_CHECKS_NEEDS, ci)
        self.assertNotIn("downstream-canary", ci)
        self.assertNotIn("Downstream canary", ci)


class ReusablePublishGuardTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Linux runner script requires POSIX Bash")
    def test_early_provider_failure_cannot_upload_stale_checkpoint_evidence(self):
        workflow = _reusable_workflow_text()
        for job_id in ("hosted", "local"):
            with self.subTest(job=job_id), tempfile.TemporaryDirectory() as temporary:
                job = _job_section(workflow, job_id)
                block = next(
                    block
                    for block in _run_blocks(job)
                    if "echo 'result_ready=false'" in block
                )
                root = Path(temporary)
                (root / "checkpoint-evidence.json").write_text(
                    "stale evidence", encoding="utf-8"
                )
                output = root / "outputs"
                process = subprocess.run(
                    ["bash", "-c", "set -e\n" + block],
                    cwd=root,
                    env={
                        "RUNNER_KIND": "invalid",
                        "GITHUB_OUTPUT": str(output),
                        "PATH": os.environ.get("PATH", ""),
                    },
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(process.returncode, 0)
                self.assertTrue((root / "checkpoint-evidence.json").exists())
                self.assertNotIn(
                    "checkpoint_workspace_clean=true",
                    output.read_text() if output.exists() else "",
                )
                upload = _step_block(job, "Upload diagnostics artifact")
                self.assertIn(
                    "steps.provider-review.outputs.checkpoint_workspace_clean == 'true'",
                    upload,
                )

    @unittest.skipIf(os.name == "nt", "Linux runner script requires POSIX Bash")
    def test_runner_result_guard_clears_stale_outputs_and_distinguishes_skip(self):
        workflow = _reusable_workflow_text()
        for job_id in ("hosted", "local"):
            job = _job_section(workflow, job_id)
            blocks = [
                block
                for block in _run_blocks(job)
                if "echo 'result_ready=false'" in block
            ]
            self.assertEqual(len(blocks), 1)
            script = (
                "set -e\nreview_args=()\n"
                + blocks[0]
                .split("# A skipped committed attempt", 1)[1]
                .split("\n", 1)[1]
            )
            for produces_result in (False, True):
                with self.subTest(job=job_id, result=produces_result):
                    with tempfile.TemporaryDirectory() as temporary:
                        root = Path(temporary)
                        executable = (
                            root / "review-sensei-venv/bin/review-sensei-github"
                        )
                        executable.parent.mkdir(parents=True)
                        executable.write_text(
                            "#!/bin/bash\n"
                            + (
                                "printf 'new result' > review.json\n"
                                if produces_result
                                else ""
                            )
                            + "exit 0\n",
                            encoding="utf-8",
                        )
                        executable.chmod(0o755)
                        for name in (
                            "review.json",
                            "outcome.json",
                            "recovery-artifact.json",
                            "publication-outcome.json",
                            "configuration-context.json",
                            "admission-context.json",
                            "checkpoint-evidence.json",
                            "checkpoint-diagnostics.json",
                        ):
                            (root / name).write_text("stale", encoding="utf-8")
                        output = root / "outputs"
                        process = subprocess.run(
                            ["bash", "-c", script],
                            cwd=root,
                            env={
                                "RUNNER_TEMP": str(root),
                                "GITHUB_OUTPUT": str(output),
                            },
                            capture_output=True,
                            text=True,
                        )
                        self.assertEqual(process.returncode, 0, process.stderr)
                        expected = (
                            "checkpoint_workspace_clean=true\nresult_ready=false\n"
                        )
                        if produces_result:
                            expected += "result_ready=true\n"
                            self.assertEqual(
                                (root / "review.json").read_text(), "new result"
                            )
                        else:
                            self.assertFalse((root / "review.json").exists())
                        self.assertEqual(output.read_text(), expected)
                        self.assertFalse((root / "recovery-artifact.json").exists())
                        self.assertFalse((root / "checkpoint-evidence.json").exists())
                        self.assertFalse(
                            (root / "checkpoint-diagnostics.json").exists()
                        )

    def test_provider_jobs_use_one_lifecycle_with_artifact_only_followup(self):
        text = _reusable_workflow_text()
        self.assertNotIn("id: publish-admission", text)
        self.assertNotIn('review-sensei-github" publish', text)
        self.assertNotIn('review-sensei-github" release-reservation', text)
        for job_id, step_name in (
            ("hosted", "Run hosted review"),
            ("local", "Run local review"),
        ):
            job = _job_section(text, job_id)
            review = _step_block(job, step_name)
            self.assertIn('" review-run ', review)
            self.assertNotIn("gh api", review)
            self.assertIn("--publication-outcome publication-outcome.json", review)
            self.assertIn('kill -TERM "$review_pid"', review)
            upload = _step_block(job, "Upload diagnostics artifact")
            self.assertIn("if-no-files-found: error", upload)
            self.assertIn("retention-days: 7", upload)
            for artifact in (
                "review.json",
                "publication-outcome.json",
                "configuration-context.json",
                "admission-context.json",
            ):
                self.assertIn(artifact, upload)

    def test_provider_jobs_hold_no_credential_and_no_write_scope_by_default(self):
        # Publication is a broker exchange: provider jobs read the repository
        # and mint an identity token, but never receive a write-scoped token.
        # The credential they can materialize is the plan's single named one.
        text = _reusable_workflow_text()
        for job_id in ("hosted", "local"):
            with self.subTest(job=job_id):
                job = _job_section(text, job_id)
                self.assertNotIn("contents: write", job)
                self.assertNotIn("pull-requests: write", job)
                self.assertNotIn("issues: write", job)
                self.assertIn("id-token: write", job)
                self.assertIn("contents: read", job)
                credential = _step_block(job, "Scope the selected backend credential")
                self.assertIn("no credential never receives one implicitly", credential)
                self.assertIn('"$CREDENTIAL_ENV" "$credential_value"', credential)
                self.assertNotIn("--allow-write", credential)

    def test_v6_workflow_is_read_only_pinned_and_fork_isolated(self):
        root = Path(__file__).resolve().parents[1]
        v6_workflow = root / ".github" / "workflows" / "review-sensei-v6.yml"
        self.assertTrue(v6_workflow.is_file(), "missing review-sensei-v6.yml")
        self.assertFalse(
            (root / ".github" / "workflows" / "review-sensei-v6-pilot.yml").exists()
        )
        text = v6_workflow.read_text(encoding="utf-8")
        self.assertEqual(check_workflow_text(text, source=v6_workflow.name), [])
        self.assertIn("workflow_call:", text)
        for scope in (
            "contents: read",
            "pull-requests: read",
            "issues: read",
            "checks: read",
            "actions: read",
            "id-token: write",
        ):
            self.assertIn(scope, text)
        for forbidden in (
            "contents: write",
            "pull-requests: write",
            "issues: write",
            "checks: write",
            "secrets: inherit",
            "pull_request_target",
        ):
            self.assertNotIn(forbidden, text)
        self.assertIn("ref: ${{ github.event.repository.default_branch }}", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("head.repo.fork != true", text)
        self.assertIn("head.repo.full_name == github.repository", text)
        self.assertIn("v6-run", text)
        self.assertIn('git --git-dir="$source_dir" archive "$workflow_commit"', text)
        self.assertIn("v6-run --help", text)
        self.assertIn("--analyze-fresh-pr", text)
        self.assertIn('--policy-root "$GITHUB_WORKSPACE/trusted-policy"', text)
        self.assertNotIn('pip install "review-sensei-github==', text)
        self.assertNotIn('pip install "review-sensei==', text)
        self.assertNotIn("review-sensei-github==", text)
        self.assertNotIn("review-sensei==", text)
        for block in _run_blocks(text):
            self.assertNotIn("${{ inputs.", block)
        for v5_file in (
            ".github/workflows/review-sensei-run.yml",
            "examples/github-actions/review-sensei-review.yml",
        ):
            v5_text = (root / v5_file).read_text(encoding="utf-8")
            self.assertNotIn("review-sensei-v6.yml", v5_text)
            self.assertNotIn("review-sensei-v6-pilot.yml", v5_text)
        dogfood_text = (
            root / ".github" / "workflows" / "review-sensei-review.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "malsabbagh/review-sensei/.github/workflows/review-sensei-v6.yml@v6",
            dogfood_text,
        )

    def test_v6_workflow_supports_hosted_runner_and_diagnostics_artifact(self):
        import yaml

        root = Path(__file__).resolve().parents[1]
        v6_path = root / ".github" / "workflows" / "review-sensei-v6.yml"
        text = v6_path.read_text(encoding="utf-8")
        workflow = yaml.load(text, Loader=yaml.BaseLoader)
        inputs = workflow["on"]["workflow_call"]["inputs"]
        self.assertEqual(
            inputs["hosted_runner"],
            {
                "description": "Single Linux runner label for hosted jobs; empty uses ubuntu-latest",
                "required": "false",
                "default": "ubuntu-latest",
                "type": "string",
            },
        )
        plan_job = workflow["jobs"]["plan"]
        self.assertEqual(
            plan_job["runs-on"], "${{ inputs.hosted_runner || 'ubuntu-latest' }}"
        )
        self.assertEqual(
            plan_job["outputs"]["hosted_runner"],
            "${{ steps.hosted-runner.outputs.label }}",
        )
        self.assertEqual(
            plan_job["outputs"]["artifacts"],
            "${{ steps.entry.outputs.artifacts }}",
        )
        v6_job = workflow["jobs"]["v6"]
        self.assertEqual(
            v6_job["runs-on"],
            "${{ fromJSON(needs.plan.outputs.runner_kind == 'local' && "
            '\'["self-hosted","linux","x64","ollama"]\' || '
            "format('\"{0}\"', needs.plan.outputs.hosted_runner || 'ubuntu-latest')) }}",
        )
        self.assertNotIn("inputs.hosted_runner", v6_job["runs-on"])

        steps = v6_job["steps"]
        step_names = [step.get("name") for step in steps]
        self.assertIn("Run ReviewSensei v6 review", step_names)
        self.assertIn("Upload diagnostics artifact", step_names)
        self.assertLess(
            step_names.index("Run ReviewSensei v6 review"),
            step_names.index("Upload diagnostics artifact"),
        )
        upload_step = steps[step_names.index("Upload diagnostics artifact")]
        self.assertEqual(
            upload_step["if"],
            "always() && !cancelled() && needs.plan.outputs.artifacts == 'diagnostics'",
        )
        self.assertEqual(
            upload_step["uses"],
            "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        )
        self.assertIn(
            "uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7",
            text,
        )
        self.assertEqual(
            upload_step["with"],
            {
                "name": "review-sensei-diagnostics",
                "path": "${{ runner.temp }}/v6-outcome.json",
                "if-no-files-found": "warn",
                "retention-days": "7",
            },
        )

    @unittest.skipIf(os.name == "nt", "hosted Linux script requires POSIX Bash")
    def test_v6_hosted_runner_label_validation_defaults_and_rejects_invalid_shapes(
        self,
    ):
        root = Path(__file__).resolve().parents[1]
        text = (root / ".github" / "workflows" / "review-sensei-v6.yml").read_text(
            encoding="utf-8"
        )
        plan_section = _job_section(text, "plan")
        step = _step_block(plan_section, "Resolve hosted runner label")
        script = textwrap.dedent(_run_blocks(step)[0])
        for supplied, expected in (
            (None, "ubuntu-latest"),
            ("", "ubuntu-latest"),
            ("   ", "ubuntu-latest"),
            ("ubuntu-latest", "ubuntu-latest"),
            ("ubicloud-standard-2", "ubicloud-standard-2"),
            ("company_linux.x64", "company_linux.x64"),
            ("r" * 128, "r" * 128),
        ):
            with self.subTest(supplied=supplied), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "outputs"
                environment = dict(os.environ, GITHUB_OUTPUT=str(output))
                environment.pop("HOSTED_RUNNER", None)
                if supplied is not None:
                    environment["HOSTED_RUNNER"] = supplied
                result = subprocess.run(
                    ["bash", "-c", script],
                    env=environment,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(output.read_text(), f"label={expected}\n")
        for supplied in (
            "ubuntu latest",
            "-runner",
            "r" * 129,
            '["self-hosted","linux"]',
            '{"group":"linux"}',
            "ubuntu-latest\nother=runner",
            "$(touch unsafe)",
            "${{ vars.RUNNER }}",
        ):
            with self.subTest(supplied=supplied), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "outputs"
                result = subprocess.run(
                    ["bash", "-c", script],
                    env=dict(
                        os.environ, GITHUB_OUTPUT=str(output), HOSTED_RUNNER=supplied
                    ),
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "hosted_runner must be one Linux runner label", result.stderr
                )
                self.assertFalse(output.exists())


class PythonWorkflowConcurrencyParityTests(unittest.TestCase):
    def test_python_and_workflow_review_groups_are_pr_scoped_sha_free_and_latest_wins(
        self,
    ):
        from review_sensei.concurrency import ReviewConcurrencyPlan

        text = _reusable_workflow_text()
        plan = ReviewConcurrencyPlan.for_pull_request("acme/api", 7)
        self.assertEqual(plan.workflow_key, "review-sensei:review:8:acme/api:1:7")
        self.assertTrue(plan.workflow.cancel_in_progress)
        self.assertNotIn("sha", plan.workflow_key.lower())
        self.assertNotIn("head", plan.workflow_key)

        first_head = "a" * 40
        second_head = "b" * 40
        automatic_a = _hosted_workflow_group(
            operation="review",
            repository="acme/api",
            event_pull_request=7,
            run_id=f"run-{first_head}",
        )
        automatic_b = _hosted_workflow_group(
            operation="review",
            repository="acme/api",
            event_pull_request=7,
            run_id=f"run-{second_head}",
        )
        self.assertEqual(automatic_a, "reviewsensei-review-acme/api-7")
        self.assertEqual(automatic_a, automatic_b)
        self.assertNotIn(first_head, automatic_a)
        self.assertNotIn(second_head, automatic_b)

        group_lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip().startswith("group:")
        ]
        self.assertEqual(len(group_lines), 4)
        command_group = group_lines.pop(1)
        self.assertEqual(
            command_group,
            "group: reviewsensei-provider-review-${{ github.repository }}-${{ needs.authoritative-preflight.outputs.pull_request_number || github.event.pull_request.number || github.run_id }}",
        )
        provider_lines = [line for line in group_lines if "provider" in line]
        self.assertEqual(len(provider_lines), 2)
        for line in group_lines:
            self.assertIn("github.repository", line)
            if "provider" not in line:
                self.assertIn("inputs.operation == 'review'", line)
            self.assertNotIn("head_sha", line)
            self.assertNotIn("inputs.head_sha", line)
            self.assertNotIn("github.sha", line)
            self.assertNotIn("github.event.pull_request.head.sha", line)
        # The provider group is not partitioned by runner kind or backend: a
        # newer review cancels an older one for the same pull request wherever
        # it ran.
        for line in provider_lines:
            self.assertNotIn("runner_kind", line)
            self.assertNotIn("backend", line)
            self.assertNotIn("needs.bootstrap", line)

        top_level, hosted, local = group_lines
        self.assertIn("github.event.pull_request.number || github.run_id", top_level)
        self.assertIn(
            "needs.authoritative-preflight.outputs.pull_request_number", hosted
        )
        self.assertEqual(hosted, local)

    def test_maintainer_commands_share_the_same_pr_write_lane_as_reviews(self):
        text = _reusable_workflow_text()
        command_template = next(
            line.split("group:", 1)[1].strip()
            for line in _job_section(text, "command").splitlines()
            if line.strip().startswith("group:")
        )
        for pr in (7, "54"):
            with self.subTest(pr=pr):
                command_group = _eval_gha_group(
                    command_template,
                    _group_context(
                        operation="command",
                        repository="acme/api",
                        preflight_pull_request=pr,
                        event_pull_request=None,
                        run_id="command-222",
                    ),
                )
                review_group = _hosted_provider_group(
                    operation="review",
                    repository="acme/api",
                    preflight_pull_request=pr,
                    event_pull_request=pr,
                    run_id="review-111",
                )
                self.assertEqual(command_group, review_group)
                reply_group = _hosted_provider_group(
                    operation="reply",
                    repository="acme/api",
                    preflight_pull_request=pr,
                    event_pull_request=pr,
                    run_id="reply-333",
                )
                self.assertEqual(command_group, reply_group)

    def test_manual_and_automatic_reviews_share_the_serialized_provider_group(self):
        automatic = _hosted_provider_group(
            operation="review",
            repository="acme/api",
            preflight_pull_request=7,
            event_pull_request=7,
            run_id="auto-111",
        )
        manual = _hosted_provider_group(
            operation="review",
            repository="acme/api",
            preflight_pull_request=7,
            event_pull_request=None,
            run_id="manual-222",
        )
        self.assertEqual(automatic, "reviewsensei-provider-review-acme/api-7")
        self.assertEqual(automatic, manual)

        workflow_automatic = _hosted_workflow_group(
            operation="review",
            repository="acme/api",
            event_pull_request=7,
            run_id="auto-111",
        )
        workflow_manual = _hosted_workflow_group(
            operation="review",
            repository="acme/api",
            event_pull_request=None,
            run_id="manual-222",
        )
        self.assertEqual(workflow_automatic, "reviewsensei-review-acme/api-7")
        self.assertEqual(workflow_manual, "reviewsensei-review-acme/api-manual-222")

    def test_different_pull_requests_are_isolated(self):
        from review_sensei.concurrency import ReviewConcurrencyPlan

        first = ReviewConcurrencyPlan.for_pull_request("acme/api", 7)
        second = ReviewConcurrencyPlan.for_pull_request("acme/api", 8)
        other_repo = ReviewConcurrencyPlan.for_pull_request("other/api", 7)
        self.assertNotEqual(first.workflow_key, second.workflow_key)
        self.assertNotEqual(first.workflow_key, other_repo.workflow_key)

        hosted_first = _hosted_provider_group(
            operation="review",
            repository="acme/api",
            preflight_pull_request=7,
            event_pull_request=7,
            run_id="shared",
        )
        hosted_second = _hosted_provider_group(
            operation="review",
            repository="acme/api",
            preflight_pull_request=8,
            event_pull_request=8,
            run_id="shared",
        )
        hosted_other = _hosted_provider_group(
            operation="review",
            repository="other/api",
            preflight_pull_request=7,
            event_pull_request=7,
            run_id="shared",
        )
        self.assertNotEqual(hosted_first, hosted_second)
        self.assertNotEqual(hosted_first, hosted_other)

    def test_reply_groups_use_run_id_and_do_not_share_the_review_cancel_group(self):
        from review_sensei.concurrency import ReviewConcurrencyPlan

        review = ReviewConcurrencyPlan.for_pull_request("acme/api", 7)
        reply = ReviewConcurrencyPlan.for_non_review_trigger("acme/api", "run-99")
        self.assertNotEqual(review.workflow_key, reply.workflow_key)
        self.assertIsNone(reply.provider)
        self.assertTrue(reply.workflow_key.startswith("review-sensei:trigger:"))

        hosted_review = _hosted_workflow_group(
            operation="review",
            repository="acme/api",
            event_pull_request=7,
            run_id="run-99",
        )
        hosted_reply = _hosted_workflow_group(
            operation="reply",
            repository="acme/api",
            event_pull_request=7,
            run_id="run-99",
        )
        hosted_reply_provider = _hosted_provider_group(
            operation="reply",
            repository="acme/api",
            preflight_pull_request=7,
            event_pull_request=7,
            run_id="run-99",
        )
        self.assertEqual(hosted_review, "reviewsensei-review-acme/api-7")
        self.assertEqual(hosted_reply, "reviewsensei-reply-acme/api-run-99")
        self.assertEqual(
            hosted_reply_provider, "reviewsensei-provider-review-acme/api-7"
        )
        self.assertNotEqual(hosted_review, hosted_reply)
        self.assertNotEqual(hosted_review, hosted_reply_provider)

        text = _reusable_workflow_text()
        cancel_lines = [
            line.strip()
            for line in text.splitlines()
            if line.strip().startswith("cancel-in-progress:")
        ]
        self.assertEqual(
            cancel_lines,
            [
                "cancel-in-progress: ${{ inputs.operation == 'review' && github.event.pull_request.number != null }}",
                "cancel-in-progress: false",
                "cancel-in-progress: false",
                "cancel-in-progress: false",
            ],
        )


if __name__ == "__main__":
    unittest.main()
