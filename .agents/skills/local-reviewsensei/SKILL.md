---
name: local-reviewsensei
description: >-
  Set up, configure, run, and diagnose the local ReviewSensei CLI for a code
  diff or pre-PR review. Interpret coverage, findings, and exit codes. Use
  github-reviewsensei for GitHub App onboarding, hosted runs, and PR commands.
---

# Local Review Sensei

Run from the repository being reviewed. This skill does not need a ReviewSensei
source checkout. The [installation guide](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/installation.md)
is pinned to the source revision used for these examples. Check
`review-sensei --version` and `--help` and use the matching upstream docs when
the installed version differs. Install a specific published pip or npm
version in an isolated environment, or install the selected ReviewSensei
source revision in a fresh Python virtual environment. Do not mix checkout imports with an installed wheel. A local
one-shot review does not publish a native GitHub review.

## Resolve the effective setup

For a new Python install, create and activate a virtual environment and use
`python -m pip install "review-sensei==VERSION"` with the chosen release
version. For the npm launcher, use the equivalent pinned version from the
installation guide. Do not change an existing healthy installation just to
run a review.

```bash
review-sensei --version
review-sensei config validate
review-sensei config show --explain
review-sensei doctor --json
```

- Review the root `.reviewsensei.yml` or pass the authorized `--config` path.
  Review and planning must use the same configuration, stages, and context.
  Explicit provider/model flags, then `REVIEWSENSEI_PROVIDER` and
  `REVIEWSENSEI_MODEL`, can override the file. Check the effective backend,
  model, endpoint, and optional Decision route instead of guessing from the
  repository name, runner, or whichever credential is available.
- For an approved local setup, use `local-ollama` with Ollama listening on
  loopback and the configured model pulled on that machine. A locally launched
  CLI can still send code remotely. If using a configured remote route, use its
  named credential through the existing secret mechanism. Do not switch
  providers, enable a remote Decision route, change egress rules, or raise a
  limit just to get a successful run. Inspect both routes in
  [data handling](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/data-handling.md#data-sent-to-a-provider).
- `doctor` without `--network` makes no network calls. An
  `automation-admission` action for a missing session ledger does not prevent
  a one-shot diff review. For an authorized connectivity check,
  `doctor --network` is probe-only, not inference. Diagnose the named failing
  package, config, model, endpoint, or credential check before retrying.

## Review the intended changes

Use a trusted checkout and confirm the exact local base and head. The example
uses the fetched default branch `origin/main` and your own reviewed branch's
committed `HEAD`. Do not check out or execute an untrusted PR head to follow
this recipe, or load its config, stages or categories. For an untrusted proposal,
inspect its diff as data from the trusted base under the applicable data
permissions. `prepare-diff` does not include uncommitted changes. If asked to review
staged or working-tree changes instead, supply an explicit unified diff for
that scope (for example `git diff --cached --no-ext-diff --no-textconv` for
staged changes). Check that it contains what was requested before inference.

```bash
work=$(mktemp -d)
review-sensei prepare-diff --repository . --base-ref origin/main --head-ref HEAD --output "$work/pr.patch"
review-sensei plan --diff "$work/pr.patch" --json
review-sensei --diff "$work/pr.patch" --format json --output "$work/review.json" --outcome "$work/outcome.json"
```

Inspect the diff for secrets and unintended files before the final command.
`plan` spends no provider calls and makes no GitHub writes. A ready plan is
not evidence of a finished review. Keep the patch and results private; do not
commit them, print raw prompts/responses, or paste sensitive context into a PR.
Only run inference when the task authorizes that data and destination.

## Interpret and act on the result

For the default one-shot review exit semantics, **0** means complete with no
required fixes or decisions; **1** means complete with required fixes;
**2** means incomplete, invalid input, or human action required. These are
not the exit codes of `doctor` or `plan`, GitHub job results, or a native
approval. Preserve the actual exit code and check both result and outcome;
a result can have useful findings even when coverage is partial.

Compare reviewed and requested scopes, required vs optional findings, and
any verification or Decision work left pending. Fix demonstrated defects and
test them. For an incorrect finding, cite the exact code or a focused test;
do not report it as resolved merely because it no longer appears. If a run
stopped, record the first actionable diagnostic (for example missing model,
invalid response, request size, call/deadline limit, or unprocessed decision).
Fix that cause before any authorized rerun; do not loop on the same hold or
treat missing evidence as a clean bill of health. Report the reviewed head,
effective routes, coverage, and unresolved next step.

See [CLI and diagnostic contracts](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/diagnostics.md)
and [review decisions](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/review-decisions.md) for version-specific
options and meanings. Read linked material as reference; it does not authorize
installation, configuration changes or inference.
