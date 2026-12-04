# Contributing

Thanks for helping improve ReviewSensei. The project is an open-source,
provider-neutral review engine that people run in their own repositories. It is
not a hosted review service. Contributions should preserve the provider-neutral
core, the validated-output boundary, and the privacy limits described in
[`SECURITY.md`](SECURITY.md) and [`docs/data-handling.md`](docs/data-handling.md).

## Supported setup

ReviewSensei supports Python 3.11 through 3.14. Use a virtual environment and
the pinned CI tools from the repository:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements/ci.txt
python -m pip install -e .
python -m pip install -e packages/python/review-sensei-github --no-deps
```

On Windows, use the equivalent `.venv\Scripts\activate` command. Do not
place provider credentials, GitHub tokens, private diffs, or raw provider
responses in the repository, tests, logs, or issue/PR descriptions.

## Development commands and expectations

The commands below support local implementation and diagnosis and must run without
provider or GitHub credentials. Required exact-head remote PR/main CI and normal
review remain authoritative. When the selected immutable commit already passes
those required remote checks, agents and release operators must not repeat a full
local suite or local release build as an additional qualification prerequisite.
Local results never substitute for missing, failing or incomplete remote checks.
For release operations, follow the
[remote-authoritative Marshal rule](docs/releasing.md#remote-qualification-is-authoritative).
Use targeted local checks when they help develop or diagnose an actual change;
keep the complete command sequence available as a local validation tool:

```bash
python scripts/check_action_pins.py
python scripts/validate_json_contracts.py
python scripts/validate_public_schemas.py
python -m ruff format --check setup.py src tests scripts packages/python/review-sensei-github
python -m ruff check setup.py src tests scripts packages/python/review-sensei-github
python -m mypy src packages/python/review-sensei-github/src
python -m compileall -q src packages/python/review-sensei-github/src
python scripts/run_checkout_tests.py --workers 4 --coverage --costs tests/fixtures/checkout-class-seconds.json --report /tmp/review-sensei-checkout-timings.json
python -m coverage report --precision=2 --show-missing --fail-under=80
python -m build --outdir dist
python -m build --outdir dist/github packages/python/review-sensei-github
git diff --check
```

The source branch-coverage floor is 80%. Ruff formatting and linting must be
clean, and mypy must pass for both source packages. Keep provider-specific transport and
authentication under `src/review_sensei/providers/`; review business logic stays
independent of GitHub and model-provider SDKs.

The registry-only core installer contract introduced with the hosted 0.3.14
workflow (ADR 0109) binds complete reusable-workflow bytes to a trusted append-only
digest list in `scripts/python_release_sources.py`. Every workflow-byte change,
including comments, needs review of all execution paths and an explicit policy
addition. Never derive allowed digests from a selected release, selector or
receipt; retain historical entries. Exercise all four actual installer scripts
with `python -m unittest tests.test_core_installation_contract` and the source,
publication-receipt and major-channel regressions. These tests supplement the
full gate sequence; they do not replace cryptographic or installed qualification.

Keep changes narrow and add tests through public seams. Provider tests should
use fake transports and must not require live API credentials. Validate provider
output before any publisher can consume it. Treat diffs, source comments,
repository context, configuration, and model output as untrusted input.

The clean-wheel check is also required for package changes. It must run outside
the checkout so the smoke test cannot import `src/`. After building
distributions, first install only the core wheel to check the engine boundary,
then install the matching hosted wheel before running the packaged dist-safe suite
extracted from the sdist:

```bash
repository_root="$PWD"
python -m build --outdir dist
python -m build --outdir dist/github packages/python/review-sensei-github
sha256sum dist/*.tar.gz dist/*.whl dist/github/*.tar.gz dist/github/*.whl
python -m venv /tmp/review-sensei-wheel-venv
/tmp/review-sensei-wheel-venv/bin/python -m pip install dist/*.whl
cd /tmp
sdist_root=/tmp/review-sensei-sdist
rm -rf "$sdist_root"
mkdir -p "$sdist_root"
tar -xzf "$repository_root"/dist/*.tar.gz -C "$sdist_root"
suite="$(printf '%s\n' "$sdist_root"/review_sensei-*/tests | head -n 1)"
export REVIEWSENSEI_CHECKOUT_ROOT="$repository_root"
export REVIEWSENSEI_DIST_SAFE_LANE=1
/tmp/review-sensei-wheel-venv/bin/python -I -m review_sensei --help
/tmp/review-sensei-wheel-venv/bin/python -I -m review_sensei --version
/tmp/review-sensei-wheel-venv/bin/python -I -c "import importlib.util; assert importlib.util.find_spec('review_sensei_github') is None"
/tmp/review-sensei-wheel-venv/bin/python -m pip install "$repository_root"/dist/github/*.whl
/tmp/review-sensei-wheel-venv/bin/python -I -m unittest discover -s "$suite/dist_safe" -v
/tmp/review-sensei-wheel-venv/bin/python -I -m unittest discover -s "$suite/downstream" -v
/tmp/review-sensei-wheel-venv/bin/python -m pip check
```

The supported command, archive SHA-256 identification, required sdist entries,
and checkout-only lane are recorded in
`tests/fixtures/distribution-contract.json`, which
`scripts/check_sdist_contract.py` enforces against the built sdist. Declaring a
new lane helper or fixture means editing that contract and `MANIFEST.in`; CI and
the checkout lane tests read the contract rather than repeating the allowlist.

Do not make the clean-wheel environment import the checkout. The import guard is
armed by default rather than by environment variable: `review_sensei.__file__`
must be beneath `sys.prefix`, and beneath `$REVIEWSENSEI_CHECKOUT_ROOT/src` is
additionally rejected when that variable is set. Only
`REVIEWSENSEI_ALLOW_CHECKOUT_IMPORT=1` disarms it. All packaged schemas must stay
readable through `importlib.resources`.

Broad checkout tests remain `python -m unittest discover -s tests -v`, which
skips `tests/dist_safe` and `tests/downstream` because they are not packages;
`tests/conftest.py` makes `pytest` skip them too, so the packaged lanes only run
the documented way, from an unpacked sdist against an installed wheel.

Linux, macOS and Windows CI run that same discovered checkout inventory through
`python scripts/run_checkout_tests.py --workers 4`. It partitions sorted test IDs
into disjoint processes with intact test classes, verifies each worker loaded
its exact inventory, and
waits for every worker even when a test fails. Separate worker logs are replayed
in worker order with inventory counts and exit codes so failures are attributable.
Discovery errors, empty inventories
and failed workers fail the lane. CI splits each lane's plan across runners
with `--shard INDEX/COUNT`: every shard computes the same complete plan and runs
only its own worker buckets (the controller phase runs in shard 1), and the lane
job runs `scripts/verify_test_shards.py` to prove that the shards agreed on one
inventory and plan, ran every bucket exactly once, accounted for every test and
passed. Sharded plans may split a class with no class or module fixtures across
workers. If hooks force original-root execution, shard 1 runs the original root
and the other shards run nothing. Module/class fixtures run inside each worker;
cross-class mutable state must not be shared. Release-preparation fixtures clone
one precommitted, normalized source seed into independent object stores instead
of repeatedly copying, hashing and committing the same tree. No live repository
or production release preparation is cached. The coverage shards run the same complete inventory in four processes each with
isolated branch-coverage data; Quality gates verifies the shards, combines every
shard's data, and retains the 80% floor. Missing worker coverage or incomplete
execution fails the lane.
Measured class costs in `tests/fixtures/checkout-class-seconds.json` affect only
scheduling; unknown classes receive a conservative per-method estimate. Refresh
these estimates from archived per-worker timing receipts, never by excluding
tests. Receipts include the discovered inventory hash, assigned/executed counts,
worker exits and elapsed times. `execution_complete` records exact inventory
execution; `coverage_ok` is null when coverage was not requested and otherwise
records whether it combined successfully. `complete` remains their aggregate
compatibility field. A damaged worker timing report fails the lane and is
recorded as a per-worker `timing_error`, without hiding subprocess exit codes.
Unreadable counts are explicit `executed: null` with empty `class_seconds`; a
valid zero count remains distinguishable and cannot match a nonempty assignment.
Combined checkout coverage is saved as `.coverage` in the runner working
directory, the public handoff consumed by the next `coverage report` command.

Use `scripts/refresh_checkout_costs.py` to refresh scheduling hints from a complete
checkout timing receipt and a JSON list of currently discovered class names.
It does not discover or run tests. The helper rejects damaged or incomplete
accounting; failed-but-fully-executed receipts require `--allow-failing-tests`
and are explicitly reported as failures. Such timings can understate successful
paths and never qualify a candidate. Obsolete cost hints are reported and omitted;
unmeasured classes remain in normal discovery with the runner's fallback estimate.
Keep the artifact, source, platform and inventory provenance with a refresh.
See [the November 14 runtime audit](docs/ci-runtime-audit-2026-11-14.md) for the
current measurement limits and preserved CI contracts.

The installed v6 provider-routing check uses synthetic PRs and credentials.
It checks the destination, model and credential on automatic and manual reviews
and both mention surfaces. Missing credentials must not fall back, and an
unauthorized mention must not reach a provider. This does not qualify a live
provider or a release. To replay against both candidate wheels installed with
pip, run from the checkout with the wheel environment's Python:
`python -m tests.test_v6_operation_provider_routes <source-sha> <core-wheel> <hosted-wheel>`.

CI's Python jobs cache public pip downloads using all pinned requirements
and both package manifests as cache inputs; they reinstall the current checkout and
run every gate. Compatibility, schemas, npm and Worker IPC lanes install
`requirements/test.txt`; quality/build additionally install the lint/build tools
in `requirements/ci.txt`. The package lane builds both engine and adapter wheels
and installs those artifacts in the clean consumer. Superseded PR CI runs are cancelled, while main CI runs finish.
Linux CI and release smoke builds use Docker's official ECR Public mirror with
the same immutable Python/Debian multi-platform digests. Both images are pulled
before building, with at most three attempts and jittered backoff for registry
failures, then used without implicit pulls; the clean consumer remains
offline. No registry login is required. Intel uses the same core-only oracle installation as other native targets.
Its pinned PyInstaller inventory check verifies both collected files and embedded
Python modules exclude the hosted package and cryptography; native CLI parity
and all five installed candidate checks remain required.

## Deterministic evaluation changes

Run the corpus validator and fixture evaluation locally before changing corpus,
schema, or evaluator behavior. CI intentionally runs fixture mode only and
must not gain live-model, data-egress, or provider-secret flags. Corpus assets
must remain synthetic or explicitly licensed, fully inventoried, bounded, and
free of private data. Changes to thresholds, matching semantics, provider/model
configuration, or corpus cases require maintainer review and documentation
rationale. The live walkthrough in [`docs/evaluation.md`](docs/evaluation.md) is
opt-in and never belongs in CI.

## Licensing of contributions

Contributions are submitted under the license that already applies to the files
you touch (MIT for the project Software unless a file or directory states
otherwise, such as the CC0-1.0 synthetic corpus under `evaluation/v1/`). You or
your rightsholder retain copyright ownership of your contribution unless a
separate written agreement provides otherwise. The root
[`LICENSE`](LICENSE) copyright notice does not assign contributor copyright to
the maintainer.

This project uses the Developer Certificate of Origin (DCO) only. A DCO
certifies that you have the right to submit the contribution under the
applicable license; it is **not** copyright assignment. **Decision (issue #89):
DCO retained; no CLA is introduced by that work.** MIT already permits
commercial reuse and sublicensing subject to its notice conditions, so a CLA is
not a prerequisite for building or selling a product on top of this project.

Any future CLA or assignment must have a documented need, reviewed terms,
maintainer approval, and prospective adoption only. It would not automatically
cover past contributions or authorize removal of existing MIT (or other)
notices. See [`docs/ownership-and-licensing.md`](docs/ownership-and-licensing.md)
and [`TRADEMARKS.md`](TRADEMARKS.md) for ownership, brand, and commercial-boundary
documentation.

## Commits and pull requests

Use focused commits with clear imperative messages. Every commit must include a
`Signed-off-by: Full Name <email@example.com>` trailer. Use `git commit -s` and
ensure the email is one you are authorized to use. See the
[DCO](https://developercertificate.org/) for the certification terms.

Open a pull request from a branch and complete the repository pull-request
template. Link the issue when applicable, explain the behavior and data-handling
impact, list validation commands and results, and update user-facing docs,
examples, schemas, or changelog entries when they change. Do not include
credentials, private diffs/source, personal data, generated review output, or
raw provider responses in commits, fixtures, logs, screenshots, or review
comments. Reviewers may request an ADR, tests, or narrower scope before
approval.

Third-party Actions in `.github/workflows` and `examples/github-actions` are
pinned to full commit SHAs with same-line release comments. The sole exception
is the public ReviewSensei reusable workflow, which intentionally follows the
protected `@v5` setup channel and is checked by the OIDC broker at runtime.
The broker still accepts `@v4` during migration.
Within one workflow, an Action repository must use a single commit pin: CodeQL's
`init` and `analyze` reject a configuration written by another release, so
dependabot groups those updates into one PR and the checker rejects any
per-workflow version skew.
Dependabot updates the pins weekly; review the resulting diff and rerun
`python scripts/check_action_pins.py`. CI and tests must remain credential-free.

## Architecture and ADR policy

For changes to provider contracts, data handling, authentication, persistence,
deployment, public schemas, dependency direction, or other long-lived
architecture, update [`docs/architecture.md`](docs/architecture.md) and add or
amend an ADR under [`docs/adr/`](docs/adr/). Follow the process in
[`docs/process/adr-process.md`](docs/process/adr-process.md), including the linked
issue/PR, validation, consequences, and rollback. Documentation-only and
isolated test changes usually do not need an ADR; record a short no-ADR reason
in the PR when the boundary is ambiguous.

## Issues and triage

Use the [issue templates](.github/ISSUE_TEMPLATE/) for bugs, feature requests,
and documentation gaps. Include a minimal reproducible example and sanitized
environment details. Maintainers triage new issues, apply labels, request
clarification, identify duplicates, and record scope or dependency decisions.
The proposed labels and optional Discussions workflow are described in
[`docs/community.md`](docs/community.md). GitHub labels, topics, and Discussions are
maintainer settings; a pull request does not apply them automatically.

## Support boundaries

Use [SUPPORT.md](SUPPORT.md) and a public GitHub Issue for questions,
troubleshooting, reproducible bugs, feature proposals, and documentation gaps.
Do not post secrets, private source, private diffs, personal data, or raw
provider responses. Report suspected vulnerabilities through [SECURITY.md](SECURITY.md)
instead of a public issue. Support is best-effort and limited to the open-source
engine, its documented CLI/workflow, and sanitized reproductions; maintainers do
not operate a hosted backend or inspect private repositories.

## Roadmap and releases

The roadmap is tracked through [GitHub Issues](https://github.com/malsabbagh/review-sensei/issues)
and the priorities recorded in the issue tracker, rather than an independent
promise of dates. See [`docs/releasing.md`](docs/releasing.md) for the release
runbook. Maintainers own version selection, changelog entries, tags, package
publication, release attestations, and incident/yank decisions. Contributors
must not push tags, publish packages, or invoke release workflows unless a
maintainer explicitly delegates that responsibility.

## Agent and maintainer review recovery

Follow [the approval recovery guide](docs/approval-recovery.md) for the installed
release. Assess each finding before an authorized disposition, use at most ten
IDs per command, and reconcile retained decisions and native threads before
retrying. `verify` does not supply missing analysis; full `rescan` and
`review continue` have distinct authority and reuse semantics. Tie command
selection to the installed versions, activated signed runner and caller
routing. Stop unchanged retry loops when there is no observed progress; retain
the exact reason and inspect the prerequisite before choosing the next operation.
Keep command examples and parser tests synchronized. Record actual App-authored exact-head
APPROVED/check receipts; a successful workflow is not approval. Never discard
evidence, reset a session or enlarge a budget to turn a withheld gate green.

## Maintainer decision-making

Maintainers are responsible for project direction, security boundaries, release
readiness, and final acceptance. Decisions should be grounded in the documented
architecture, ADRs, reproducible evidence, and the project's open-source-first
scope. Maintainers may request changes, defer proposals, or close issues that
are duplicates, unsupported, unsafe, or outside scope, while explaining the
rationale when practical. Community feedback is welcome, but approval does not
transfer release, merge, or publication authority.

When completing reviews as an agent, distinguish fresh `rescan` from the explicit
remaining-coverage route in the recovery guide. Confirm installed version and
caller applicability before requesting it. Serialize commands for one PR, retain
the original source events, and verify actual native APPROVED/check/thread
receipts; do not equate resolving comments, a green workflow or merge with approval.

For finalization diagnostics, inspect the versioned `approval-progress`
observation when available. Null means unknown, and decided-thread reconciliation
is not a declaration that every native thread is resolved. Follow the indicated
next action after reconciling uncertain writes; do not repeat unchanged commands
or treat a requested check conclusion as a confirmed publication.

Hosted 0.3.14 introduced the separate operational-failure observation described
in the recovery guide. Confirm that installed version or a compatible later
release, then inspect the first phase/stage and original budget facts before
retrying an unchanged
operation. An attempted HTTP adapter request is not proof of network dispatch;
retain uncertain native outcomes and do not broaden permissions from a generic
transport error. These observations never supply approval authority.
