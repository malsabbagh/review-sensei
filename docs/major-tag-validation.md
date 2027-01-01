# Major-channel validation

`major-tag-validation.yml` validates a public workflow channel without moving
tags, publishing packages, invoking providers or writing to PRs. For `v6`
it tests both wheels built from the signed workflow commit. Other numeric
major channels use the exact installed-PyPI qualifier from `published-cli.yml`. Before a future v5
move, the owner runs the [candidate gate](releasing.md#verify-the-candidate-before-an-authorized-move)
against the recorded old object and the automatic installed-Python receipts.
That receipt is scoped to the old-object lease. Post-move rechecks and workflow
outputs require evidence for the promoted tag object.

## Admission and integrity

The `push.tags: ["v*"]` filter is a glob. The gate matches the **whole name**
against `v(?:0|[1-9][0-9]*)`: `v5`, `v6`, `v123` qualify; immutable semver,
prerelease, uppercase, suffixed, leading-zero and deleted tags do not.
Creation and force-update both produce push events. Promote one channel at a
time: GitHub can omit events for pushes containing more than three tags.

The gate uses the existing `release_docs.py` GitHub-verified annotated-signature
policy. Lightweight and nested tags fail. The major object's peeled source
must match the event and belong to reviewed `main` history.

### v6 workflow source

The gate binds the GitHub-verified tagger account on the exact signed object to
the repository owner. It reads the caller, the public `review-sensei-v6.yml`
callable and both package manifests at the peeled commit. The planner must
install both projects from its `job.workflow_sha` checkout. The runner must
build its wheel pair from the called commit, record its source and both wheel
digests, and invoke the installed `review-sensei-github v6-run`.

Each Linux/macOS, Python 3.11/3.14 lane fetches protected `main` without
persisting credentials. It requires the frozen validator and admitted source
to be exact commit objects in that history before selecting either locally.
The source has its own worktree. The lane builds both wheels from its Git archive.
GitHub Actions cache access is disabled for the entire promotion validator,
including default-branch dispatches. The final job runs the frozen validator on
a separate runner and reads the gate receipt. Each installed lane checks
the exact manifest versions, hosted dependency pin, installed import origins
and dependency consistency. A synthetic PR served over loopback runs the
installed planner and console command through the disabled automatic-review
policy. The full six installed suites also run. Each lane's `summary.json`
records its commit, two wheel hashes, entry results and suite counts. These
hashes identify the wheels built in that lane. Python publication has its own
immutable tag, release and attestation evidence.

The App renders its bundled stable caller without querying GitHub for a tag.
CI checks the template and reusable workflow together. The standalone migration
CLI retains its separate checks against the signed release. A change to either artifact's
bytes requires updating the paired SHA-256 values in the hosted package's
`fixtures/v6-setup-contract.json` and the migration skill's bundled copy.
Run `tests.test_v6_setup_contract` against that source. Its fixtures exercise
the managed upgrade, invocation bindings, provider secrets and the actual
planner and runner entry points with a read-only fake GitHub PR.

For a local managed caller, `review-sensei-github setup --public-workflow-tag v6
--diff` previews the migration. Use `--migrate --write` to apply it in the
checkout. The local command uses its packaged caller and preserves the repository
configuration. Hosted execution and promotion follow the qualification above.

### Published Python channels

For v5 and the other published-wheel channels, the exact stable immutable release tag, Python and site
manifests, published GitHub release, authoritative release binding, asset
digests and successful source-bound Python release jobs must agree. Overall
Release success and npm assembly/publication are not admission requirements. Channel numbers
are independent of package versions: `v5` can select `0.6.21`.

Hosted-only releases bind the selected workflow source to the hosted signed tag.
The immutable engine tag and core GitHub release can bind an older source only
when the recognized complete core build inputs are identical. The receipt
records that core source separately as `release_source_sha`, preserves each
project's own publication provenance and rechecks both sources. Missing proof,
changed inputs or an unrecognized build recipe refuses this exemption. See
[ADR 0105](adr/archive/0105-hosted-only-python-release-sources.md).

The asset inventory is an exact four-item set: one bounded five-item API page
must contain no fifth asset and advertise no next page. Missing/malformed headers
or an oversized response fail closed. GitHub API, attestation and
dispatch calls fix the authority to `github.com`, ignoring ambient `GH_HOST`.
Subprocess failures report a stage and exit code or timeout without raw
stdout/stderr; debug logging is disabled for these calls.

The wheel is downloaded by a validated numeric GitHub asset id, hashed and
verified with the existing `gh attestation verify` policy: repository, Release
workflow, immutable tag ref, source digest and GitHub-hosted runner. The later
PyPI wheel must match that digest **before installation**. The gate also reads
one internal `METADATA` entry (at most 64 KiB, at most 4,096 ZIP entries) and requires the package name/version
before advertising eligibility; it never imports or executes the wheel.

Both engine and hosted wheel/sdist pairs must also exist on public PyPI and be
unyanked. Bounded HTTPS reads hash the exact bytes; a credential-free verifier
checks PyPI publication signatures/transparency and binds the repository,
workflow, immutable ref, source digest, publishing run/attempt, GitHub-hosted
runner and protected `pypi` / `pypi-github` environment. The hosted wheel metadata
must pin the exact engine version. GitHub and PyPI engine wheel hashes must
agree; both verified wheel hashes are passed into the installed CLI lanes.
Missing Python artifacts, invalid provenance, a failed latest required Python
job, or a source mismatch refuses eligibility even if npm succeeds. A pending
or failed npm job remains independent, with its original status unchanged.
For a reused core from the combined-workflow era (0.6.19–0.8.8), installed
qualification checks the six Python jobs and original publisher execution in
the signed core's known workflow. Split releases still require the complete
Python run, including its result recorder. Pages uses its own full-distribution gate.
See [ADR 0095](adr/archive/0095-pypi-qualified-major-channel.md) for next-release rollout.

Tagged workflow files are parsed as bounded data in the admission job.
The published-wheel surface checks cover caller/reusable inputs, explicit optional
provider secrets, repository read permissions, Action pins, four exact-version
installation lanes, source-based version resolution and two publication
metadata-token paths. Duplicate YAML keys, aliases and executable tags fail.
The existing `job.workflow_ref`/`job.workflow_sha` binding is preserved.
Actionlint/current docs omit these properties, but an observed downstream run
resolved the correct callee tag object and installed 0.6.21. This warning is
retained as a diagnostic, not a proven runtime failure. Substituting caller
`github.workflow_*` fails the identity contract.

## Installed CLI and stale promotions

The four installed lanes use fresh environments. Published-wheel lanes install
the verified public pair. Credentials, pip overrides and source import paths are removed;
imports must resolve inside that environment's `site-packages`. The existing
five suites exercise config precedence, machine output, exit status, limits,
error paths, fixture/loopback transport/cancellation and mocked operation safety.
Zero/inconsistent receipts, timeouts, nonzero exit and failed cases fail jobs.
The installed lifecycle inventory runs through two isolated processes within
the existing 300-second suite deadline. Every declared contract module,
including cases added by its `load_tests` hook, stays in the inventory. Each
worker starts with a fresh interpreter (`spawn`), then rechecks exact installed
versions and import boundaries; the parent
compares discovered and executed test IDs and rejects missing, duplicate,
empty, skipped or failed evidence. This avoids serial lifecycle overrun without
increasing the deadline or reducing coverage.
Every report includes the full discovered inventory and declared contracts.
Unconfirmed worker execution is explicit: `tests_run` is unknown (`null`),
`known_tests_run` counts only validated worker reports, and `execution_complete`
is false. Skips and expected/unexpected failures use `FAIL` rows with a specific
`kind`; multiple failing subtests retain one canonical parent-test row and a
failure count. Failure records must cover their exact assigned inventory too.
Skipped subtests also belong to their active parent method's failing row;
`skip_events` retains their count. A failing row's `kind` records its first
failure category, while later failures leave its status sticky at `FAIL`.
Confirmed execution means a structurally validated report, not passing
assertions: full execution with failed assertions can be complete and still
fails qualification through its failed rows and nonzero exit.
Each worker must execute the discovered method IDs in their declared loader
traversal order; reordering is rejected along with missing or duplicate methods.
Reports distinguish submitted, unsubmitted and confirmed contracts. Submission
does not prove a worker started or completed: submitted but unconfirmed work
has unknown execution, including reports not collected after another worker fails.
A pool creation/entry failure precedes contract submission: it reports zero
confirmed tests, a `worker-pool` failure and `execution_complete: false`.
Consumers must inspect failure/completion fields, not treat a non-null count
as successful qualification.
Sanitized artifacts are retained on failure; environments and binaries are not.
Every gate or recheck requires a fresh output directory. An existing evidence
directory is rejected before reads and its receipt is left unchanged.
The gate exposes its uploaded receipt artifact ID to final validation. A retry
of an installed lane retains that exact same-run artifact, even when the gate
itself succeeded in an earlier attempt; it does not construct a new artifact
name from the retry attempt. Final identity and lane-result rechecks still run.
This reuse applies only to installed-lane retries of a successful gate in the
same workflow run. A skipped/failed gate or missing upload fails closed; a new
workflow run must qualify anew and cannot borrow an earlier run's receipt.

All lanes freeze validation code to one protected default-branch checkout SHA.
Same-channel concurrency cancels older runs. The final job requires every CLI
lane to pass and rechecks the exact major object/source. For v6 it rechecks the
owner signature and reviewed-main ancestry. Published-wheel channels also
recheck the immutable release, asset inventory, both signed Python tags and
exact PyPI artifact identities. Green evidence names an exact object/source; the tag can move
again after the last read. A later head is never silently substituted.

## Actual promotion mechanism

Before a future v6 move, use the [v6 candidate gate](releasing.md#verify-a-v6-workflow-candidate).
Its receipt binds the signed **old** object and the proposed source. To
revalidate an **already promoted** v6 after this validator reaches main, use
the default-branch dispatch bridge below with `--channel v6` and the current
signed object and peeled source from the promotion record.

```sh
python scripts/dispatch_major_tag_validation.py --channel v6 \
  --tag-object "$promoted_v6_object" --source-sha "$promoted_v6_source"
```

The helper checks the current identity and prints the command. With separate
authorization, add `--dispatch` to submit the four source lanes and final
recheck on main. This path requires no tag move.

Tag-push workflows run from the tagged revision. A new workflow on main is
absent from already immutable releases: it cannot retroactively validate the
completed `v5 -> 0.6.21` move or a rollback to a historical target lacking it.

The current promotion uses a local signed Git push with an old-object lease,
the existing `gh` **user** credential helper and the existing SSH agent signer.
It does not use an Actions `GITHUB_TOKEN`, so recursion suppression does not
apply. No annotated push payload was captured. If GitHub exposes the tag object,
the gate binds it; a peeled-only event binds the source and freezes the observed
object, but cannot identify a same-source re-sign completed before admission.
Receipts expose both `event_binding` and boolean `event_object_bound`. A source
binding qualifies the observed current signed object and release, not proof of
which tag object caused the event; consumers requiring that proof use dispatch.
Resolving the current ref again cannot reconstruct a missing event tag object.

For historical targets, exact object binding or `GITHUB_TOKEN` suppression, use
the default-branch dispatch bridge with values from the promotion receipt:

```sh
python scripts/dispatch_major_tag_validation.py \
  --channel v5 --tag-object EXACT_SIGNED_OBJECT --source-sha EXACT_PEELED_SOURCE
```

This makes authenticated, bounded GitHub network reads and prints the exact
command; an offline or unauthorized host fails with a safe stage diagnostic.
“Historical target” means an old release **currently selected** by the channel,
such as an authorized rollback, not replaying a superseded promotion. Both the
helper and gate reject stale object/source pairs; there is no historical bypass.
A separately authorized
post-promotion operation adds `--dispatch`. The helper rechecks both identities
and never moves tags or creates credentials. `workflow_dispatch` is exempt from
token recursion suppression, but needs existing caller Actions authorization.
This read-only workflow does not add permissions or credential scopes. Missing
workflow/rejected dispatch is a blocker; dispatch acceptance is not completion.
The parser pin has one source, `requirements/major-tag-validation.txt`, included
by normal CI and installed by both major-validation workflows.

See GitHub's [event/recursion rules](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows),
[manual workflow rules](https://docs.github.com/actions/managing-workflow-runs/manually-running-a-workflow)
and [context reference](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts).

## Acceptance evidence and limitations

Local read-only acceptance verified signed `v5`/`0.6.21` source
`90287a9d847d07668327980684beab85c3e19d39` and the actual wheel attestation for
`58f9ed48e8df2434c2136ba9e57c260e606fd550e396cd422ee2efd1d4d4ef31`.
That exact PyPI wheel passed **1,082** portable checks on macOS ARM64/Python3.14.
These are installed-process/seam checks with fixtures, not live models or writes.
An observed downstream bootstrap resolved the exact signed callee
object/source and installed 0.6.21. The hosted lane failed later with
`action_required: paused`; no publication success or command-lane execution
is claimed. The static context warning did not cause that runtime failure.

`major-tag-validation-ci.yml` runs the event/gate contract tests, the immutable
0.6.23/0.1.1 published-wheel regression, and the four v6 source lanes for
changes to the validator. Protected source CI exercises both installed v6
entry points on the exact candidate distribution build.

No new tag, dispatch, release or paid provider call was performed. Before merge,
the new tag-push trigger cannot be proven live. Future authorized execution must
establish the promotion's four CLI lanes. This does not prove native/npm/Windows limits,
broker/OIDC grants, live writes, real provider maxima, every permutation or a fix
for the existing giant-line evaluation slowdown.
