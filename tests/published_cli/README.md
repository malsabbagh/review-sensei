# Published CLI qualification

This suite runs unattended against two **exact PyPI wheels**, the engine
`review-sensei` and the hosted runtime `review-sensei-github`, installed together
in a newly created virtual environment. The hosted wheel must pin exactly the
engine version under test. It never installs `latest`, falls back to a source
checkout, configures credentials, or makes paid model/GitHub calls. Expectations
are ordinary contracts: known released defects remain failures.

```sh
python scripts/qualify_published_cli.py --version 0.9.6 --github-version 0.3.41 \
  --output /tmp/qualification-unique
```

The workflows read the hosted version from the released commit's
`packages/python/review-sensei-github/pyproject.toml`, the same source the hosted
runtime workflow installs from. Releases before the hosted split (0.6.22 and
earlier) cannot be qualified by this harness.

The output directory must not already exist. By default, exit 0 requires all six suites to
complete and pass; failed installation, propagation, process timeouts, malformed
receipts, or failed assertions exit nonzero. `summary.json` binds requested and
installed versions, package origins, both wheel SHA-256s, dependency versions, retry
receipts, suite totals, and exclusions. Per-case results include process exits,
bounded call accounting, coverage checks, and sanitized stdout/stderr from
synthetic inputs. The Actions artifact includes these machine-readable receipts.

The installer tries the requested public PyPI wheel at most six times (45 seconds
per attempt, five 15-second pauses), then fails explicitly. Dependency installation
has a separate 180-second bound. Pip configuration, caches and provider credentials
are excluded. Suites each have a 300-second process ceiling and smaller individual
case ceilings. The full lane has a 25-minute Actions ceiling. A missing/corrupt
receipt preserves the suite name and process exit (`TIMEOUT` on deadline), uses
null rather than invented counts, and cannot satisfy qualification. Other
selected suites still run and report independently.

`qualify.py` drives the installed console process with deterministic fixture
responses. `transports.py` drives real loopback HTTP and POSIX SIGINT with fake
Ollama responses. The two hosted suites use the installed v6 runner and
synthetic GitHub, coordinator and provider transports. `operations.py` exercises
routing, authorization, single-writer ownership, interruption and resume.
`operation_state.py` exercises durable publication and independent verification.
It starts fresh fixtures with only serialized remote state, checks the actual
provider request count and asserts the native verdict or a hold for each case.
It also exercises `issue_comment` through `v6-run` for the 32 KiB human
reply boundary and verifies native reply receipts during replay and recovery.
See [the installed operation contracts](../../docs/validation/published-consumer-run-paths.md).

Each current operation suite runs in its own isolated Python process with
socket connections blocked. Before discovery, it checks pip's installation
receipt and compares the installed bytes to both wheels, except for the
pip-generated RECORD. The suite records each package's product file count.
The reply cases load the registered `review-sensei-github` console entry
point and pass it the real `v6-run` arguments with synthetic transports.

The launcher records SHA-256 digests for the selected operation fixtures only.
It runs current operation suites in a separate tree containing only those
verified files. The staged tree contains neither runtime source package.
The four-suite source lane excludes both operation suites. The pinned historical
regression retains its original five suites and old hosted fixtures. A passing
current receipt must identify both exact versions and every declared test
method in order. A skip, missing method, duplicate or partial run fails.
Required checkout CI runs `python -m unittest tests.published_cli.test_bootstrap`
because the ordinary pytest shards exclude this directory. When adding a
method to a selected class, update the tested totals and the published
operation contract table together. A newer contract can expose a real failure
in an earlier wheel. Keep that failure visible.
A bootstrap exception leaves the counts unknown and its traceback in the
suite stderr file. The stable workflow retains available receipts and stderr
on failure without allowing canary verification to proceed.

`seam_boundaries.py` supplements console tests with installed
model/budget constructor boundaries; those are not evidence of live inference.
The launcher supplies the wheel's provenance (`published`, `called-source`, or
`signed-v6-baseline`) to `qualify.py`, `seam_boundaries.py` and `transports.py`.
All three use the same explicit resource-contract catalog in the launcher and
independently validate the installed engine. The published 0.9.3 wheel uses a
120-second default and 600-second ceiling. The exact signed v6 source
`fbfb7e628b76a972d50f289207fb1f43bdce1010` uses 600/900 seconds; the updated
called source uses 600/1,800 seconds. The immutable 0.6.23 PyPI baseline remains
at 120/600 seconds and at most 32 provider calls. The frozen transport
fixtures expect two attempts for malformed JSON and one HTTP 503 attempt
with a two-call unified cap. Current source expects four and two respectively.
Both versions stop after three transient failures with the default call cap.

Source qualification selects that legacy contract only by its exact commit.
Otherwise it reads `source-resource-profile.txt` from the selected commit and
requires a recognized Git blob ID. A missing or unknown profile fails; there
is no version-only or working-tree fallback. This profile selects expectations,
not release eligibility. The signed-channel gate, source checkout, installed
wheel version/digest checks, and real CLI boundary assertions still apply.

When running a suite directly, select the artifact's actual source lane.
`--review-deadline-ceiling-seconds` is an optional assertion, not an override.
An unknown version/source pair or a disagreement with the installed boundary
fails before cases run. A new version needs an explicit, independently reviewed
catalog entry; neither a version number nor the wheel's reported limits alone
establishes qualification.
Cases test numeric/type limits, canonical config precedence, diff admission,
chunking and cumulative calls, normalized output, retry/correction, persistence
replay, CLI help/version, and coverage safety. Nine very large packing cases are
available with `qualify.py --large-total-work`; they are excluded from this bounded
default lane. Native/npm packages, additional checkout-only reply reassessment and race tests, real
provider quality and all combinatorial interactions need separate evidence.

The lifecycle inventory also loads `test_provider_common_flow_contract`: one
factory-parameterized contract runs actual Ollama, HTTPS OpenAI-compatible and
strict-routing OpenRouter adapters through captured synthetic transports. It
covers canonical CLI dispatch and shared engine/reassessment/replay seams; it
does not qualify live endpoints or a full installed/deployed configuration cross
product. See `docs/validation/provider-common-flow.md` for the exact boundary.

The `Qualify published CLI` workflow admits automatic verification only after
`Release review-sensei-github` completes successfully; failed/cancelled attempts skip its
jobs. Its gate reads
the **same run attempt's** PyPI job from the GitHub API, requires its success, and
reads the exact `workflow_run.head_sha` manifest as data to resolve the version.
Before installed tests it resolves the engine's signed source and waits up to
90 minutes for that exact `release.yml` publication to succeed, including an
original-run retry. It rechecks both immutable tags and publication attempts
after the wait. This single hosted event covers both publication orders and
hosted-only releases without creating duplicate matrices from paired completions.
It does not execute or check out release-event code and does not download upstream
artifacts. A failed/missing publication gate is an explicit failure and tests are
not reported as passing. A manually dispatched run requires an exact version.
See GitHub's [workflow jobs API](https://docs.github.com/rest/actions/workflow-jobs).

The existing release workflow, tags, PyPI/npm publishing, deployment and secrets
are unchanged. Permissions are contents-read and gate-only actions-read. The
standard ephemeral GitHub token is used only by the publication gate. The workflow
must be merged onto the default branch before a future `workflow_run` event can
launch it. Its Linux/macOS Python 3.11/3.14 lanes require execution in Actions before
those platforms can be claimed qualified. Windows is not covered by this workflow.

The original 0.6.20 release failed five console cases and POSIX cancellation in
independent Mac qualification. Those original assertions were independently green for
unpublished candidate commit `a1854ffd37bb72309b35ee7aa051e555af1536af` (1,208 independent checks, including operation discovery/state).
The related hosted missing-token and page-two operation-record defects are also included in the workflow expectations. This integration should land after that fix PR is reviewed; a published release
containing those fixes is needed for an all-green installed lane. It does not
weaken assertions for current 0.6.20 or publish a replacement.

`live_canary.py` is an optional, separate local probe. It accepts only the existing
`OLLAMA_API_KEY` and the approved DeepSeek 4.1 Flash / GLM 5.3 cloud identities, uses
small synthetic input and a two-call limit, and saves hashes/counts instead of raw
provider payloads. The Actions workflow never invokes it and adds no credentials.

`lifecycle.py` reuses the packaged approval lifecycle and local CLI tests against
the exact installed engine and adapter. It covers trusted classification through
persisted eligibility, mixed media/generated confirmations, clean-process exits,
and the preserved PR308 five-disposition ledger. Synthetic broker fixtures are
not authentication evidence for the original grant. Known failures in an older
PyPI release remain failures; candidate-wheel success does not qualify PyPI.
The lifecycle receipt retains one canonical row per parent method, including
the count of its failing subtests, separately from executed method identities.

The immutable major-validator baseline deliberately selects its original five
contracts with repeated `--suite` options and `--historical-baseline`, preserving
the exact 0.6.23/0.1.1 wheel digests and original historical operation fixtures.
That explicit mode rejects any other pair, digest or suite inventory before
installation. It does not claim those old bytes implement newer lifecycle behavior.
Default qualification always selects current entry tests and never falls back.
Default post-publication qualification runs all six suites; receipts always list
selected and excluded suites so a subset cannot be mistaken for full coverage.

Lifecycle contracts load from every file declared in `lifecycle.CONTRACTS` under `tests/dist_safe`,
so a same-named module elsewhere on the search path cannot shadow them. Receipts
include `tests_run` separately from row counts, a sanitized `load_error` for file
import failures, and an explicit failed `empty-suite` row if discovery is empty.
Neither condition counts as passing qualification.

Lifecycle qualification requires every declared method to pass. Skips,
expected failures and unexpected successes deliberately fail qualification,
even when unittest would accept them; `kind=skipped`, `kind=expected-failure`
and `kind=unexpected-success` distinguish these outcomes from assertion errors.
No expected-failure decorator exempts a released contract from this requirement.
`tests_run` counts confirmed parent methods; passing subtests use their parent's
passing row, while failing subtests mark that same parent row as failed and
increment `subtest_failures`. Skipped subtests likewise use their parent's failing row and increment
`skip_events`. If a worker's execution cannot be confirmed,
`tests_run` is `null`, `known_tests_run` counts validated worker reports only,
and `execution_complete` is false. These failures still produce an ordinary
failed receipt and nonzero process exit; the qualification driver validates
row totals and exit status without requiring an integer `tests_run`.
The same two `spawn` workers start expensive contracts first. Python 3.11 starts
override metadata immediately: observing original Python frames without
`sys.monitoring` makes those journeys substantially more expensive than on newer
interpreters. The fallback observer matches the exact live code object and
forwards all events to an existing callable profile hook, but examines only
Python call/return events for its own watches. Two fixture scopes that start
before invoking a known ordinary Python function can use a plain-call trace on
an otherwise uninstrumented Python 3.11 thread. Only exact original code
identities receive callbacks; no installed code is wrapped or replaced.

Every declared method is still required within the same 300 seconds. A stale or
duplicate scheduling priority fails before any submission.
`dispatch_order` records actual submissions; confirmed contracts, method IDs and
rows stay in canonical inventory order. Independently flushed `lifecycle stage=`
stderr records show worker entry and return/error, the parent's wait and validated
acceptance, pool shutdown, and the receipt write against one monotonic clock.
A pool constructor or context-entry error emits `pool-start-failed`; a stall
during that phase leaves only `pool-start`.
A worker's terminal marker does not attest parent acceptance, and no marker
substitutes for the validated `results.json`. A timeout can retain only a prefix
of the canonical unittest summaries even when later contracts have finished.
The loader validates every declared resolved path before executing any file,
rejecting a contract file or directory symlink that escapes its declared location.
The qualification ref supplies trusted test code; these path checks do not
attest the harness contents or make arbitrary test code safe to execute.

The lifecycle inventory additionally runs the shared fresh-process baseline
recovery, provider deadline and OpenRouter CLI configuration contracts. These
exercise isolated synthetic state/transport against the exact installed wheels;
the baseline and deadline children independently check their installed origins.
The OpenRouter sentinel matrix captures the actual strict Morph request and
proves selected-key isolation/missing-key refusal without live provider I/O.
These bounded additions do not qualify all hosted operation/control combinations
or promote any model. See [the remaining acceptance matrix](../../docs/validation/remaining-lifecycle.md).

The declared large public lifecycle composition also runs from sdist-extracted
fixtures against both installed wheels. Its 100 SHA-256 and 250 compact-ID
profiles use one required path and 100/250 ordinary historical comments; they
do not qualify 250 rich independent identities or 100/250 distinct paths. Four
fixture modules are explicitly retained by the distribution contract. Product
imports stay under the wheel environment; socket connections are forbidden.

The OpenRouter metadata/routing contract is part of the default lifecycle
inventory after publication as well as the sdist package lane. Its captured
transport is synthetic and does not qualify a live target or approval.

The same inventory includes the shared provider common-flow and discussion
deadline contracts. Six configuration factories run identical engine journeys:
local Ollama, approved DeepSeek and GLM cloud settings, default and explicitly
permitted custom HTTPS OpenAI-compatible endpoints, and strict OpenRouter.
Protocol envelopes vary in factory fixtures; lifecycle assertions are shared.
See [the provider matrix](../../docs/validation/provider-flows.md). Captured
transports establish deterministic composition, not live/deployed qualification.
