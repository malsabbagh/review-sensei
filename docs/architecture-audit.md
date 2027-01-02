# Standalone architecture audit

Run `review-sensei architecture-audit` manually with local Git object databases.
It reads committed objects, never checks out or executes the subject, and has
no PR, publisher, approval, repair or scheduling interface. No other Sensei
installation is needed. An audit reports only the approved checks on its
subject repository at the supplied instant.

## Try a reproducible audit

From this source distribution's Git checkout, with the candidate installed,
use the synthetic owner-approved policy and disposable Git histories.
The constant pin below applies only to this fixture.

```sh
vectors=tests/fixtures/architecture/v1
work=$(mktemp -d)
python3 "$vectors/repositories.py" "$work/demo"
pin=30c518fa15a4822011f5ee302f53221cd9cbed65267755ba2a79851f5ff4f748
audit_fixture() {
  review-sensei architecture-audit --request "$vectors/drift.request.json" \
    --repo "app=$work/demo/app" --approved-baseline "$pin" "$@"
}
audit_fixture --plan
audit_fixture --receipt "$work/run.json" > "$work/report.json"
audit_fixture --format markdown
audit_fixture --verify "$work/report.json" \
  --report-digest 83ce4c72377ec41722f3fd0b0d282fea936e87c2de1441a8cc761d971422202e
```

The drift request selects an earlier commit even though the fixture ends on
a rename. Expect one finding at `core/service.py:1`. The clean vector imports
`sdk_tools`. The prohibited prefix is `sdk` or its dotted children.

## Audit your repository

1. Obtain an immutable baseline and its canonical digest from an independent
   owner approval record. Use the [baseline example](../tests/fixtures/architecture/v1/baseline.json)
   as a format reference. Keep stable IDs and give policy edits new revisions.
   An inferred design, a previous result, or an `approved_by` string cannot
   supply this authority. Anyone with the ability to choose the pin controls
   the policy. Keep that input outside the audited tree.
2. Bind each rule to the owner repository ID, full commit, exact Markdown path
   and raw SHA-256. Only required, bounded, digest-matching documents pass
   repository context admission. The pinned rule declaration specifies the
   check. Prose is never compiled into policy. Packaged architecture lens
   defaults remain independent of this repository's optional rules.
3. Resolve refs once. Copy the [request shape](../tests/fixtures/architecture/v1/clean.request.json),
   insert the approved baseline verbatim, its digest and the project ID.
   For each repo capture `commit=$(git rev-parse --verify 'HEAD^{commit}')`
   and `git rev-parse "$commit^{tree}"`. Sort the unique snapshot by repo ID.
   Use UTC seconds such as `2026-01-01T00:00:00Z` in `evaluated_at`.
   Use `baseline: null` and `baseline_digest: null` without an approval
   argument for inventory only. Use `--plan` to see files and gaps.
4. Use one request per subject with the same project vector. Repeat
   `--repo ID=DIR` for policy and contract peers. Review resolves IDs through
   these trusted local bindings. Use distinct, non-nested Git worktree or
   bare repository roots. Never derive directories from the wire data.

A Manager operator can repeat the following invocation after freezing each
new snapshot and evaluation instant. Manager owns cadence and reservation.
An independent operator can use the same files. No recurring job is installed.

```sh
review-sensei architecture-audit --request "$request" \
  --repo "app=$app_dir" --repo "peer=$peer_dir" \
  --approved-baseline "$owner_pin" --cache "$private/app.cache" \
  --receipt "$private/$run.execution.json" > "$private/$run.report.json"
```

Keep cache and receipt files outside the subject repositories, in an
operator-private directory with one writer. Treat the cache as trusted local
state. Its checksum detects accidental corruption. Never import an untrusted
cache. Retain the exact original request, report, execution receipt, approved
digest, package digest and Git objects separately.

## Preview an offline knowledge snapshot

Use an explicitly supplied artifact and a separate grant from the trusted
operator. Bind each repository ID to its permitted local Git root.

```sh
review-sensei knowledge-snapshot preview --snapshot "$snapshot" --grant "$grant" \
  --repo "app=$app_dir" --repo "peer=$peer_dir"
```

A `sensei.knowledge/1` manifest contains `producer`, `extractor`,
`scope_digest`, `policy_digest`, a sorted `repositories` vector
(`id`, `commit`, `tree`), `coverage`, `redaction`, `omissions`, `facts` and
`digest`. A fact contains `id`, `repo`, `path`, `blob`, inclusive one-based
`start` and `end` lines, `kind`, `subject`, `target`, `origin`, `confidence`
and `evidence_digest`. These fields are illustrated by the synthetic
[two-repository test](../tests/core/test_sensei_core_1.py) and its
[manifest builder](../tests/support/synthetic_knowledge.py).

The grant pins the producer, extractor, scope digest, policy digest and
repository vector independently. It also supplies a `paths` mapping from each
repository ID to its exact allowed relative paths, and an independently
obtained `snapshot_digest`. Keep the grant outside producer control. A changed
grant requires a new projection. A digest is a content pin, never permission.

The preview emits a redacted JSON status and counters. Exit 0 requires
`verified`. Exit 2 indicates `incomplete`, `stale`, `incompatible`, `denied`
or `invalid`. The same preview is available as
`review_sensei.core_snapshot.verify_snapshot(raw, grant=grant, roots=roots)`.
Verification covers the artifact and cited Git bytes. It confers no rule
approval, finding disposition or authority to dispatch. Omit the preview for
new runs that do not use external snapshots. Existing audit requests and
receipts are self-contained.

## Expand a pinned diff with advisory impact leads

Select the snapshot and grant together with independently trusted subject base
commit and tree IDs. The existing audit request pins the candidate and peers.
The grant's repository vector and policy digest must match that request.

```sh
review-sensei architecture-audit --request "$request" --approved-baseline "$owner_pin" \
  --repo "app=$app_dir" --repo "peer=$peer_dir" \
  --knowledge-snapshot "$snapshot" --knowledge-grant "$grant" \
  --impact-base "$base_commit" --impact-base-tree "$base_tree"
```

The JSON impact result includes native diff paths, required paths and
supplemental leads. It reports how many required paths lacked observed snapshot
facts and how many relevant cited leads could not be confirmed. The planner
uses the old and new native import graphs and source/test grouping. Both
endpoints of a rename stay in the file inventory. Simple absolute Python
imports and unambiguous imported calls can corroborate supplemental leads
in permitted local and peer files when the pinned root and `src/` layouts
identify a unique module owner. A competing module or package prefix leaves
the citation unconfirmed, even when the competitor is unchanged. Ownership is
checked against Git tree metadata from the pinned repositories. Passing an
imported receiver to an unresolved call withholds call evidence for that
receiver and its descendants. Other imports and independent calls can still
corroborate leads. A corroborated lead remains advisory.

The optional `--plan` reports counts from the native plan. An audit reports
native execution, coverage and finding counts and retry bounds. Impact output
lists only grant-permitted paths backed by eligible sources. Native cache and
execution receipt files remain private and carry the evidence used by the
standalone audit. Keep using the standalone audit for complete native findings
and replay. The impact summary supplies no PR approval or verdict authority.

A refused required snapshot exits 2 before cache or receipt writes. Incomplete
native discovery, including a diff over the inventory budget or a missing base,
forces the full authorized candidate audit and leaves the impact coverage
incomplete. A mismatched base tree is refused. Omit all four impact options to
use the standalone audit for new jobs. The impact options use static JSON mode.

## Interpret the evidence

Exit 0 means a document was produced. Exit 2 indicates refusal. A partial
result can still contain confirmed drift. An `aligned` result requires
completed coverage of all applicable obligations. Inventory-only runs make
no conformance claim. Execution describes coverage of applicable obligations.
Inventory-only execution may complete without a baseline. Inventory-level
gaps such as a missing subject still make execution partial. A clean subject
cannot prove project-wide coverage.

- `forbidden_import` checks Python imports against a dotted prefix.
  `forbidden_dependency` checks declared names in PEP 621 dependencies,
  simple requirements lines and npm dependency maps. No dependency install
  or dynamic resolution is performed.
- `no_cycles` follows supported static Python imports across batches and
  reports ordered source anchors including the closing edge. Resolution is
  syntactic, with package, relative and src-layout support. Runtime imports,
  ambiguous resolution and wildcard imports can leave gaps.
- `contract` compares UTF-8 consumer files against the exact producer
  `peer` and `target` path by Git blob identity. Both ends are mandatory.
  The producer must be a distinct registered repository. Missing pins
  produce incomplete snapshot coverage. A missing peer stays unknown. This checks byte equality only.
- `retry_amplification` checks an ordered Python invocation path in the pinned
  snapshot vector. A declared layer or a retry setting alone does not prove
  that the layer invokes the next entry, uses the retry setting, or retries
  the same failure. Supported proofs use unambiguous imports, direct calls
  and same-module helpers, literal bounded `range` loops or module constants
  actually consumed by those loops, and matching built-in catch/exhaustion.
  The policy's final entry must call a modeled terminal operation. Numeric
  bounds are static for a repeatable failure, not an observed runtime count.
  Shared mutable budgets, unknown SDKs, ambiguous dispatch, unresolved branches
  and recursion remain incomplete. Only the matching failure and an actually
  reached delay contribute to retry, backoff and jitter conclusions. The
  existing v1 report schemas are unchanged; regenerate historical R6 reports
  and cache records before comparing against this proof revision.
- `semantic` uses a separately selected named `--provider-profile` with
  `profile: semantic-v1` or a credential-free `--fixture-response FILE`.
  No provider is selected by default. Remote named profiles also require
  `--allow-data-egress URL` on this invocation. The URL must exactly match
  the selected remote profile's base URL and the single destination set by
  the operator in `REVIEWSENSEI_ARCHITECTURE_APPROVED_ENDPOINT`. Configure
  that value in the trusted host environment, independently of project files
  and invocation arguments. Neither value can set or redirect a destination.
  The local operator controls the process. A wrapper accepting untrusted
  requests must keep its environment and provider arguments separate from
  the request, which contains no endpoint or named provider settings.
  Omit this flag for local profiles. A credential alone grants no
  permission. Named profiles fix the endpoint, model and routing policy.
  Custom endpoint overrides are unavailable. Review the destination and
  [data handling](data-handling.md) before opting in. A model observation
  carries a validated line and leaves coverage incomplete. Only deterministic
  checks can confirm drift. A failed, invalid or skipped result leaves a gap.
- Exceptions bind an exact rule, repo and literal path under the owner pin.
  Owner and rationale are mandatory. At the UTC expiry the underlying finding
  returns. A historical receipt keeps its evaluation instant.

Patterns match path segments case-sensitively. `**` spans zero or more
segments. Overlapping module assignments leave an explicit gap. Each matched
rule/path pair has one coverage row, including excluded or unsupported
required files. Unmatched patterns have their own unknown row. A file outside
the rule scopes has no rule obligation. Module coverage is separate.
Root documentation and text files belong to the repository root. Unmapped
files, including those in inventory-only runs, have an unknown
`_inventory` row, even outside rule scopes. Assign them with an approved module mapping. For multiple
import uncertainties the first reason is retained through resolution.
Plan `gaps` and the execution receipt's `inventory_gaps` include each
unknown file's reason and path, even outside rule scopes. The report covers
approved obligations. For example, an unsupported file unrelated to a
Python import rule cannot invalidate that check. An unsupported file matched
by the rule makes coverage partial.
The plan separates excluded, unknown and read files, public definitions,
dependency edges, module batches
and mandatory boundaries. Primary byte offsets are zero-based and half-open.
Anchors use one-based lines, with line 1 as the file anchor for an empty file.
Both `line` and `end_line` must be positive integers. V1 uses single-line
anchors. Consumers must check equality at runtime as JSON Schema cannot
compare sibling values. Replay validates both against the exact source.
Binary, generated and vendor files, links, submodules, missing blobs and
unsupported languages are explicit. The local read limits are 4 MiB per blob
and 128 MiB total distinct subject blobs. Git SHA-1 object IDs are required.

The planner measures UTF-8 frames. Semantic inputs repeat required context
without counting it toward source coverage. Set `--max-bytes` to the selected
route's usable byte capacity, allowing for output tokens and wire framing.
The default and maximum are both 262144 bytes. This is an operator ceiling,
independent of provider context limits. No token-to-byte conversion is
assumed. An oversized encoded request fails its obligation before dispatch.
Exhaustion partway through a file leaves that obligation unknown with
`provider_budget` and no partial clean evidence.
The call limit defaults to eight, with a five-minute inference deadline.
`--plan` makes zero calls. Inference receives only the scoped primary text,
module/path, architecture lens and approved expectation/document through
local sanitization. JSON responses have `verdict` (clean, observation or
unknown) and an absolute integer `line` within the admitted slice. The
planner refuses sanitized frames that change the primary line range.

## Replay and comparison

With request mode `incremental`, only complete evidence can seed reuse. Review
rebuilds the inventory and propagates changes through prior and current
reverse dependencies. Policy, exceptions, module, peer, tool, parser, lens
and route identities participate. Parser identity includes the Python patch
version. The call limit caps new work and does not invalidate completed
evidence. Named route identity includes the adapter,
endpoint, model, routing policy, timeout and maximum output tokens. Changes
to either budget invalidate reuse because they can affect completion.
Fixture identity includes the response content. Credentials never enter
these digests. The evaluation instant is applied after
reuse. Uncertain effects, incompatible or corrupt evidence and non-ancestor
history force recomputation. A partial result never replaces the cache.
`--full` bypasses reads while preserving the original request digest.
A completed sweep updates the requested external cache. Omit `--cache`
for an isolated comparison. The execution receipt records actual work,
provider calls by obligation and fallback reasons.

Use `--verify REPORT --report-digest PIN` with the original inputs for
read-only replay. Deterministic evidence is reconstructed and independently
pinned semantic observations are retained without contacting a provider.
For a control run add `--full --compare REPORT --report-digest PIN` with a new
`--receipt FILE` on the same request. This reports variation in evidence,
coverage or verdict.

For both verification and comparison with `semantic-v1`, supply
`--previous-receipt FILE` and `--previous-receipt-digest SHA256` from
the original execution. Save the receipt with `--receipt` at audit time
and retain both pins independently of the files being presented later.
Verify the exact compact receipt bytes as written. The receipt binds the
report, coverage, snapshot, work and provider accounting. Offline checks
cannot prove a live inference occurred when the caller supplies untrusted
pins. Older semantic receipts without per-obligation counts require a new
audit. Static replay needs only the original report pin.

Switching providers or named
destinations is refused before dispatch. A configuration change such as a
different answer on the same fixture transport counts as
variation even with identical evidence. Offline replay must exactly match
the original pinned report. The comparison uses that original document,
records the prior receipt and configuration digests, and distinguishes
`evidence_changed` (coverage, findings, execution or conclusion) from
`config_changed`. Either change makes `variation` true. Live model results may vary.

## Wire format and installed qualification

The packaged [baseline](../src/review_sensei/schemas/architecture-baseline-v1.schema.json),
[request](../src/review_sensei/schemas/architecture-request-v1.schema.json)
and [report](../src/review_sensei/schemas/architecture-report-v1.schema.json)
use closed v1 objects. Hash compact sorted-key UTF-8 JSON with unescaped
Unicode, no duplicate keys, floats or trailing newline, preserving array order.
Use lowercase SHA-256. Omit only `report_digest` when hashing the report.
Finding identity hashes the array of project ID, subject ID, rule ID, scope
and ordered [repo ID, path, line] triples. The inventory digest hashes the
path-sorted [path, Git mode, object ID] rows. Consumers must verify the
independent request, approval and report pins and every relevant obligation.
A receipt grants no authority to change files or publish a decision.

Run the following once per installed Python and npm executable using a new
output directory outside the checkout. The harness saves exact receipts,
uses a private scratch Git object store for the planted SDK import and
performs no live inference. The first-party check covers the OpenAI import
clause on the seven declared core files under a synthetic test approval.
The full cross-tool pilot and live provider qualification are separate.

```sh
python3 -I scripts/qualify_architecture_audit.py \
  --executable "$installed_bin" --source "$(git rev-parse HEAD)" \
  --output "$private/new-qualification"
```

## Optional Sensei Core activation modes (`standalone`, `preview`, `enabled`)

Standalone ReviewSensei requires no Sensei Core installation and never imports
`sensei_core` when invoked without Core activation flags. Operators who install
a compatible pinned `sensei-core` wheel into the same interpreter can opt in per
invocation or through a local `sensei.activation/1` profile:

- `--core-profile PATH`: explicit local `sensei.activation/1` JSON profile.
- `--core-mode standalone|preview|enabled`: per-invocation override within
  operator ceilings (cannot widen budgets, destinations, or lower protections).
- `--core-explain --json`: redacted readiness and refusal diagnostics with zero
  credential reads, zero side effects, and `authorization_granted: false`.

### Runnable synthetic examples per mode

```sh
# 1. Standalone (default — works identically with or without sensei-core installed)
review-sensei architecture-audit --request "$request" \
  --approved-baseline "$owner_pin" --repo "app=$app_dir"

# 2. Read-only readiness diagnostic (zero credential reads, zero side effects)
review-sensei architecture-audit --core-profile "$profile" \
  --core-mode preview --core-explain --json

# 3. Preview (verifies policy/candidate/peer pins, snapshot & mandatory coverage;
#    zero provider/Decision calls, zero cache/receipt writes, zero approvals)
review-sensei architecture-audit --core-profile "$profile" --core-mode preview \
  --request "$request" --approved-baseline "$owner_pin" \
  --repo "client=$client_dir" --repo "gateway=$gateway_dir" --repo "service=$service_dir" \
  --knowledge-snapshot "$snapshot" --knowledge-grant "$grant" \
  --impact-base "$base_commit" --impact-base-tree "$base_tree"

# 4. Enabled (verifies Core + Review build compatibility, consumes verified
#    impact/managed index, and runs full independent source discovery)
review-sensei architecture-audit --core-profile "$profile" --core-mode enabled \
  --request "$request" --approved-baseline "$owner_pin" \
  --repo "client=$client_dir" --repo "gateway=$gateway_dir" --repo "service=$service_dir" \
  --knowledge-snapshot "$snapshot" --knowledge-grant "$grant" \
  --impact-base "$base_commit" --impact-base-tree "$base_tree"
```

### Exit behavior, refusal recovery, hosted holds, and rollback

- **Exit codes:** `0` = ready / audit document emitted; `1` = Core activation
  hold or refusal (e.g. `core_absent`, `incompatible_build`, `unsupported_route`,
  `admitted_downgrade_forbidden`); `2` = invalid arguments, malformed profile, or
  baseline/pin/snapshot refusal (`audit_pin_mismatch`, stale grant, missing root).
- **Same-version incompatible builds:** A build advertising the same version
  (such as published `0.9.12` predating snapshot, impact, privacy, dispatch, and
  execution-ledger adapters) is refused with `incompatible_build` before any
  effect. Upgrade both wheels to pinned compatible digests; standalone commands
  remain functional in the meantime.
- **Hosted publication holds:** Hosted writers (`V6PilotRunner`, workflow event
  publishers, external `autofix.publish`, and `LIVE_CANONICAL_CUTOVER_ENABLED`)
  remain explicitly held under protected Core activation until independently
  qualified against trusted deployment settings. Repository changes under review
  cannot opt themselves into a different provider or publisher.
- **Rollback to standalone:** Omit `--core-profile` and `--core-mode` (or pass
  `--core-mode standalone`) for **new** work. Previously admitted operations keep
  their original protection, private `DispatchJournal`, continuity witness,
  checkpoint binding, reservation, and settlement receipts. Never delete an
  unsettled (`pending`) journal to force a rerun; reconcile with an independently
  verified native receipt first, and purge only disposable caches.
