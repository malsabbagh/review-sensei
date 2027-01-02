import importlib.util
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from review_sensei_github.setup import _tagged_workflow

from review_sensei.errors import ReviewInputError

_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_action_pins.py"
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
    "workers-qualification, workers, codeql, static-quality, coverage-shard, "
    "package-build, package-verify]"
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


class ActionPinPolicyTests(unittest.TestCase):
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
            Path(__file__).resolve().parents[2]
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
        root = Path(__file__).resolve().parents[2]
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

        root = Path(__file__).resolve().parents[2]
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
            Path(__file__).resolve().parents[2]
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
            Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        self.assertIn("language: [python, javascript-typescript]", text)
        self.assertIn(REQUIRED_CHECKS_NEEDS, text)
        self.assertIn('require_success "${{ needs.codeql.result }}"', text)

    def test_required_checks_require_every_shard_and_lane_aggregate(self):
        import yaml

        workflow = (
            Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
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
        for aggregate, expected_needs in (
            ("quality", ["static-quality", "coverage-shard"]),
            ("package", ["package-build", "package-verify"]),
        ):
            with self.subTest(aggregate=aggregate):
                self.assertEqual(jobs[aggregate]["needs"], expected_needs)
                self.assertEqual(jobs[aggregate]["if"], "${{ !cancelled() }}")

    def test_regular_ci_checks_the_published_cli_inventory(self):
        import yaml

        workflow = Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml"
        jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
        self.assertIn("static-quality", jobs["required-checks"]["needs"])
        command = "python -m unittest tests.published_cli.test_bootstrap"
        steps = [
            step
            for step in jobs["static-quality"]["steps"]
            if step.get("run", "").strip() == command
        ]
        self.assertEqual(len(steps), 1)
        self.assertNotIn("if", steps[0])
        self.assertNotIn("continue-on-error", steps[0])

    def test_compatibility_matrix_and_pytest_xdist_gates(self):
        import yaml

        workflow = (
            Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
        )
        jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
        expected_shards = {
            ("ubuntu-latest", "3.11"): 6,
            ("windows-latest", "3.12"): 6,
            ("macos-latest", "3.13"): 3,
            ("ubuntu-latest", "3.14"): 2,
        }
        grouped: dict[tuple[str, str], list[int]] = {}
        for item in jobs["compatibility"]["strategy"]["matrix"]["include"]:
            key = (item["os"], item["python-version"])
            self.assertEqual(item["shards"], expected_shards[key])
            grouped.setdefault(key, []).append(item["shard"])
        self.assertEqual(set(grouped), set(expected_shards))
        for key, shards in grouped.items():
            self.assertEqual(sorted(shards), list(range(1, expected_shards[key] + 1)))
        compat_runs = "\n".join(
            step.get("run", "") for step in jobs["compatibility"]["steps"]
        )
        self.assertIn(
            'python -m pytest -n auto --shard "${{ matrix.shard }}/${{ matrix.shards }}"',
            compat_runs,
        )
        for job_name in ("compatibility", "coverage-shard", "quality"):
            runs = "\n".join(step.get("run", "") for step in jobs[job_name]["steps"])
            self.assertNotIn("scripts/run_checkout_tests.py", runs)
            self.assertNotIn("scripts/verify_test_shards.py", runs)
        pkg_runs = "\n".join(step.get("run", "") for step in jobs["package"]["steps"])
        self.assertIn("pytest -n auto", pkg_runs)
        self.assertNotIn("scripts/run_installed_test_suites.py", pkg_runs)
        self.assertNotIn("scripts/verify_test_shards.py", pkg_runs)
        coverage_runs = "\n".join(
            step.get("run", "") for step in jobs["coverage-shard"]["steps"]
        )
        self.assertIn(
            'pytest -n auto --shard "${{ matrix.shard }}/2" '
            "--cov=review_sensei --cov-branch",
            coverage_runs,
        )
        quality_cov = next(
            step
            for step in jobs["quality"]["steps"]
            if step.get("name") == "Branch coverage"
        )
        self.assertIn("coverage combine", quality_cov["run"])
        self.assertIn(
            "coverage report --precision=2 --show-missing --fail-under=80",
            quality_cov["run"],
        )

    def test_codeql_job_is_read_only_and_not_pull_request_target(self):
        workflow = (
            Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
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
            Path(__file__).resolve().parents[2]
            / ".github"
            / "codeql"
            / "codeql-config.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("deploy/cloudflare", codeql_config)
        self.assertIn("packages/npm/cli", codeql_config)

    def test_ci_proves_findings_gate_on_committed_fixtures(self):
        workflow = (
            Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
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

    @unittest.skipIf(
        os.name == "nt", "Hosted Linux argument assembly requires POSIX Bash"
    )
    def test_ci_restores_strict_branch_coverage_and_bounds_workflow_identity(self):
        import shlex

        import yaml

        root = Path(__file__).resolve().parents[2]
        ci_text = (root / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("--fail-under=80", ci_text)
        self.assertNotIn("--fail-under=75", ci_text)
        self.assertNotIn("--cov-fail-under=75", ci_text)
        jobs = yaml.safe_load(ci_text)["jobs"]
        measured = next(
            step
            for step in jobs["coverage-shard"]["steps"]
            if step.get("name") == "Branch coverage shard"
        )
        commands = [shlex.split(line) for line in measured["run"].splitlines() if line]
        command = next(c for c in commands if "pytest" in c)
        self.assertIn("-n", command)
        self.assertEqual(command[command.index("-n") + 1], "auto")
        self.assertIn("--shard", command)
        self.assertIn("--cov=review_sensei", command)
        self.assertIn("--cov-branch", command)
        self.assertIn("--cov-fail-under=0", command)
        self.assertFalse(measured.get("continue-on-error", False))
        self.assertEqual(measured["env"], {"COVERAGE_CORE": "sysmon"})
        shard_setup = next(
            step
            for step in jobs["coverage-shard"]["steps"]
            if "actions/setup-python@" in step.get("uses", "")
        )
        self.assertEqual(shard_setup["with"]["python-version"], "3.14")
        coverage = next(
            step
            for step in jobs["quality"]["steps"]
            if step.get("name") == "Branch coverage"
        )
        self.assertIn("coverage combine", coverage["run"])
        self.assertIn("coverage report", coverage["run"])
        self.assertIn("--fail-under=80", coverage["run"])
        self.assertFalse(coverage.get("continue-on-error", False))
        # Branch data is measured and reported by the same interpreter.
        setup = next(
            step
            for step in jobs["quality"]["steps"]
            if "actions/setup-python@" in step.get("uses", "")
        )
        self.assertEqual(setup["with"]["python-version"], "3.14", "quality")
        self.assertIn(
            ("ubuntu-latest", "3.11"),
            [
                (item["os"], item["python-version"])
                for item in jobs["compatibility"]["strategy"]["matrix"]["include"]
            ],
        )
        compat_step = next(
            step
            for step in jobs["compatibility"]["steps"]
            if "pytest" in step.get("run", "")
        )
        compat_command = shlex.split(compat_step["run"])
        self.assertNotIn("--cov=review_sensei", compat_command)
        self.assertIn("-n", compat_command)
        self.assertEqual(compat_command[compat_command.index("-n") + 1], "auto")
        self.assertFalse(compat_step.get("continue-on-error", False))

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

    def test_dogfood_caller_matches_generated_setup_template(self):
        from review_sensei_github.setup import _prepared_recovery_workflow

        repo_root = Path(__file__).resolve().parents[2]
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

    def test_setup_v4_run_name_matches_worker_template(self):
        from review_sensei_github.setup import _resolve_trigger_workflow

        root = Path(__file__).resolve().parents[2]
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
        root = Path(__file__).resolve().parents[2]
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
            Path(__file__).resolve().parents[2]
            / "examples"
            / "github-actions"
            / "review-sensei-review.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("options: [review]", text)
        self.assertNotIn("options: [review, reply]", text)

    def test_ci_runs_fixture_evaluation_without_live_or_secret_flags(self):
        workflow = (
            Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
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
            Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
        )
        self.assertIn(
            "npm pack --ignore-scripts --dry-run --json packages/npm/cli",
            workflow.read_text(encoding="utf-8"),
        )

    def test_public_npm_restores_posix_artifact_modes(self):
        workflow = (
            Path(__file__).resolve().parents[2]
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
        workflow_root = Path(__file__).resolve().parents[2] / ".github" / "workflows"
        workflow_paths = sorted(workflow_root.glob("*.yml"))
        github_hosted_runs_on = (
            re.compile(r"^runs-on: ubuntu-latest$"),
            re.compile(r"^runs-on: macos-15-intel$"),
            re.compile(r"^runs-on: \$\{\{ matrix\.os \}\}$"),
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
                    self.assertTrue(
                        any(pattern.match(line) for pattern in github_hosted_runs_on),
                        msg=f"{workflow.name} has unrecognized runner: {line}",
                    )

    def test_package_job_records_digests_and_runs_packaged_dist_safe_tests(self):
        workflow = (
            Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
        )
        text = workflow.read_text(encoding="utf-8")
        self.assertIn("sha256sum dist/*.tar.gz dist/*.whl", text)
        self.assertIn("REVIEWSENSEI_DIST_SAFE_LANE=1", text)
        self.assertIn("REVIEWSENSEI_REQUIRE_INSTALLED=1", text)
        self.assertIn('REVIEWSENSEI_CHECKOUT_ROOT="$GITHUB_WORKSPACE"', text)
        self.assertIn("pip install dist/*.whl", text)
        self.assertIn('-I -m pytest -n auto -o addopts="-q" "$suite/dist_safe"', text)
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
        installed = _run_block_containing(text, "REVIEWSENSEI_REQUIRE_INSTALLED=1")
        self.assertEqual(
            installed.strip().splitlines()[0], "sha256sum -c dist/SHA256SUMS"
        )

    def test_downstream_canary_is_operator_gated_and_excluded_from_required_checks(
        self,
    ):
        root = Path(__file__).resolve().parents[2]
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
    @unittest.skipIf(os.name == "nt", "Linux runner script requires POSIX Bash")
    def test_v6_workflow_is_read_only_pinned_and_fork_isolated(self):
        root = Path(__file__).resolve().parents[2]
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
        for v5_file in ("examples/github-actions/review-sensei-review.yml",):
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

        root = Path(__file__).resolve().parents[2]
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
            "always() && !cancelled() && steps.retry.outputs.mode == 'review' && "
            "needs.plan.outputs.artifacts == 'diagnostics'",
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
        root = Path(__file__).resolve().parents[2]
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


if __name__ == "__main__":
    unittest.main()
