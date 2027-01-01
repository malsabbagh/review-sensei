# Frozen decision evaluation and proposed smoke

No live call is authorized or recorded by this source change. Fixture success is
contract evidence, not evidence of improved model quality.

## Paired baseline

Freeze the repository commit, `evaluation/v1/corpus.json`, every asset digest in
that corpus, review configuration, decision configuration, requested model versions,
actual returned identities and evaluation code before any run. Preserve the
existing `evaluate_fixture()` exact-conformance control and thresholds unchanged.
Reuse `evaluation.run_case(..., fixture_exact=False)` and the existing corpus
matching/scoring functions for paired disabled/enabled services. Do not remove
decision receipts to manufacture equality with an old exact oracle.

Use the existing off-by-one, shell-injection, layer-violation, clean-guard and
missing-regression-test examples as adjudicated synthetic expectations. Add an
explicit annotation sheet for optional preference, missing evidence, exact and
lookalike duplicate pairs, and a multi-commit sequence (concern persists, prose
changes, independently demonstrated fix, authorized human disposition). Freeze
that sheet and the candidate-to-expectation mapping before inference. Human review
of ambiguous labels remains pending; these cases cannot certify quality until the
labels are settled. Use identical input snapshots and review model/settings for
each pair. Retain generation variability rather than attributing it to triage.

Report actionable precision, known-defect recall (separately for serious defects),
false blocking findings, duplicate count, reopened concerns, unresolved cases,
latency, total calls and bytes. Use the original run counters and decision receipt:
`MeasuredProvider` alone counts only the review provider. Unknown usage remains
unknown. Report paired sample counts and every regression; do not average away a
lost serious defect. Promotion requires preserved serious-defect recall, no false
approval from incomplete processing, and a documented improvement in at least one
target measure. Otherwise record insufficient evidence and keep recommendations
withheld. Existing evaluation/promotion policy remains authoritative.

## One concrete live-test proposal

First qualify local Ollama only, on an operator-identified machine with an already
installed explicitly versioned small model. Proposed model: `qwen3.5:4b`, subject
to the operator confirming the exact installed digest and hardware. Endpoint:
`http://127.0.0.1:11434/api/generate`; proxies disabled; no credential or model pull.
Use synthetic public corpus excerpts only. Proposed cap: six physical inference
calls in total, 64 KiB aggregate input, 32 KiB aggregate output and 120 seconds
wall time; zero remote spend. Run one empty-inventory control and a bounded subset
covering a real defect, optional concern, missing evidence and duplicate ambiguity.
Stop on the first contract, privacy or budget discrepancy. Retain sanitized model
identity, choices, usage, counters and timing; retain no raw prompts/responses.

This is a proposal, not an executed or scheduled test. Approval must identify the
actual runtime/model digest and confirm the six-call cap. OpenRouter qualification
follows separately with a provisioned Jev route, explicit upstream/ZDR policy and
an additional approved monetary cap; the local proposal does not authorize it.

## Clef cross-push equivalence

The [frozen V6 equivalence corpus](../evaluation/decision-equivalence/v1/README.md)
isolates duplicate linking from primary review and triage. It scores both the
selected witness and the resulting thread link, with disabled and deterministic
offline controls. It also describes a separately approved one-call direct Clef
canary. Neither the corpus nor its replay tool can make a live request.

## What this can and cannot close

Classification can help candidate relevance, optional-versus-defect presentation,
duplicate suspicion and choosing focused verification. Measure those effects.
It does not close caller lifetime, unknown-effects accounting, durable retention,
authenticated authority, recovery source provenance, title/comment freshness or
terminal settlement gaps. No new matrix gap is closed merely because this feature
is present or a PR merges.

## Review-by-exception: how to run the paired pilot

**No repository is enrolled by these tools.** The [exception policy](review-decisions.md)
changes no legacy defaults. A shadow decision is a *proposal*, not the GitHub review
that actually ran. Do not give an evaluator a token capable of reviewing, writing,
or merging. Keep private diff and finding evidence outside the repository; only
publish aggregate reports. Do not save raw provider replies.

### 1. Freeze the cohort before looking at either arm

One row = one PR and one immutable head. Use a prospectively chosen window, record
every eligible and ineligible PR, freeze the sampling seed/size, and register
independently identified clean controls. Include genuinely clean positives;
do not rebrand a planted-bug canary as clean. The initial class is one consenting
repo, non-fork, complete primary coverage, with workflows and sensitive changes
excluded. Keep distinct model/runtime/configuration revisions in separate cohorts.

Use the same normalized primary output, full diff, revision and native gate
facts for the Clef-off control and the isolated shadow proposal. Never rerun
primary discovery separately per arm or use real approvals *after* overrides as
the shadow proposal. The collector verifies the source receipts first. These
local programs check structural integrity and pairing, **not** the identity
of the person who supplied files or the date on which a seed was chosen.

Run with the project installed. The evaluator makes no network calls:

```sh
python scripts/evaluate_clef_shadow.py freeze cohort.json
python scripts/evaluate_clef_shadow.py prepare cohort.json capture.json > blind.json
# An independent reviewer now audits ONLY the blind manifest and exact full diffs.
python scripts/evaluate_clef_shadow.py score cohort.json capture.json truth.json matches.json
```

Record the returned cohort commitment independently **before** producing the
captures. `prepare` selects all verdict disagreements and all proposed blocker
clearances (including a removed blocker on a PR that stays blocked); it also
selects the precommitted number of agreed approvals by seeded ranking, and all
independent clean controls. Strata may overlap; a PR counts once. Give only
`blind.json` and the corresponding full diffs, independently verified against
the exact base/head and diff digest, to the blind reviewer. Do **not** give them
automated comments, settlement reasons, sampling strata, prior gold labels, or a
link to a PR conversation exposing the arms. Review the whole diff, not just
the candidate list. Have the reviewer record any *additional* defects they find
and freeze that label file before mapping findings to labels.

### Data contract (private, structured JSON)

- All `*_sha256`, case IDs, candidate IDs, handoff IDs and adjudicated defect IDs
  are lowercase 64-hex hashes. `base_sha`, `head_sha`, and `runtime_sha` are full
  40-hex Git SHAs. Object digests below are SHA-256 of canonical JSON (sorted
  keys, no whitespace, UTF-8 without ASCII escaping). Raw file digests are
  SHA-256 of the exact bytes.
- **cohort.json**: `{version: 1, kind, sampling_seed, agreement_sample, cases}`.
  `kind` is `synthetic`, `checker_661`, or `shadow_capture`; never mix cases of
  different provenance. Each case has `binding, eligible, clean_control, inventory`.
  The `binding` has `pr_sha256, base_sha, head_sha, runtime_sha, diff_sha256,
  primary_sha256, policy_sha256, evidence_scope, evidence_scope_sha256`.
  Salt the repository/PR pseudonym privately.
  Bind the shared policy (including model, eligibility, trusted classification,
  gate/thread snapshot and evaluation revision, excluding only the treatment
  switch). `inventory` lists **all** opaque primary/carried finding identities,
  not just the ones that survived. Use claim-instance digests rather than
  local batch IDs. Use a different PR for each sampled row.
- **capture.json**: `{cohort_sha256, pairs: {CASE: {off, shadow, decisions}}}`,
  where `CASE = digest(binding)`. Every frozen case must appear in both arms.
  Each arm has `binding, verdict, blockers, handoffs, operator_seconds`.
  `verdict` is the *whole-PR* `approve`, `request_changes`, or `hold` from
  its finalized evaluation, on identical native gate/thread and policy facts.
  A successful decision receipt is **not** an approval. A safely abstaining or
  unavailable projection is a hold, not a missing PR. `blockers` contains
  candidate IDs. `handoffs` lists distinct manual-review actions requested in
  the projection log (not author fixes, elapsed time, or CLI calls); null =
  unobserved. `operator_seconds` is independently timed active operator work
  for this arm; use null when unmeasured, including ordinary counterfactual
  shadow runs. Never estimate time from a number of comments.
- `decisions` maps **every** inventory ID to `{dispatch, settled_at_round,
  unprocessed_reason, clearance}`. Dispatch is `never_sent`, `possibly_accepted`,
  `completed`, or `unknown` (no decision receipt). For unsettled work the
  settlement round is null, not zero; actual settlement uses 0–3.
  `unprocessed_reason` uses the runtime's closed vocabulary, or null.
  `clearance` is null unless the shadow policy actually applied
  `disproven_verified` or `optional_carveout`. No free text. The initial literal-return
  proof is deliberately narrow; report zero observed clearances as zero, not as
  proof of broader contradiction handling.
- **truth.json**: `{manifest_sha256: digest(blind.json), audits: {CASE:
  {diff_sha256, status, blockers}}}`. `status: full_diff` requires an
  independent audit of the complete exact diff; a clean full audit has
  `blockers: {}`. Otherwise omit the audit or use `status: unknown` and no
  labels. `blockers` maps the *auditor's independent* defect IDs to `serious` or
  `other`. Finding a defect in a supposed clean control is a real result.
- **matches.json**: `{truth_sha256: digest(truth.json), matches: {CASE:
  {CANDIDATE: DEFECT_OR_NULL}}}`. Match each candidate to the auditor's blind
  defect *after* freezing truth. Multiple candidates may describe one defect.
  Null = independently adjudicated not a blocker. **Omitted** = unresolved
  mapping; never silently count it as false. A defect with no correspondence
  in a fully reconciled primary inventory is a shared discovery miss, even if
  both models agreed. Do not relabel the truth to match model output.

The score reports correct unattended decisions / fully audited eligible PRs,
alongside total eligible, sampled, unselected, unknown, and per-stratum counts.
An unattended request for changes must cover **all** audited blockers for a
dirty head without a spurious or unmapped blocker. Holds earn no unattended
credit. Unknown mappings are explicitly shown, not counted as success. Misses,
serious misses, false findings removed by *each* mechanism, unsafe approvals,
and incomplete mappings are separate. Handoffs and independently measured
operator seconds use different denominators; compare paired observations, not
totals from differently timed arms. Sampling intentionally overrepresents
disagreements: an unweighted audited ratio is **not** population accuracy. The
tests reuse the two frozen synthetic corpora for plumbing controls; no fixture
or [#661](https://github.com/malsabbagh/review-sensei/pull/661) negative
control establishes provider quality or a valid unattended clean approval.

### Optional: collect a detached decision observation

The hosted helper reads existing, private inputs after real publication. Use
trusted installed wheels, in a separate process with no GitHub token. Do not
execute code from a PR. Freeze the checksummed original diff, *pre-decision*
primary result and trusted config, plus the existing App-authored V6 review
write-intent and matching confirmed completion markers. Do not save raw
provider traffic. The operator is responsible for authenticating the original
records against the PR; matching hashes alone do not authenticate authorship.

```sh
python scripts/replay_clef_shadow.py --snapshot snapshot.json \
  --snapshot-sha256 "$FROZEN_SNAPSHOT_SHA256" --config trusted.yml \
  --diff full.patch --primary primary.json
```

The private snapshot JSON has `repository, pull_request, base_sha, head_sha,
config_sha256, diff_sha256, primary_sha256, publication_intent, publication_receipt,
finding_classification, unresolved_carried_blockers`. The last two are trusted
host observations (use null when unknown; never invent `validated-inputs-v1`).
All three file digests and the independently recorded snapshot digest bind exact
bytes. By default the command checks inputs without resolving credentials or
calling either provider. Only if the configured route, input and spend are
authorized, add `--invoke-configured-providers`; an optional
`--evidence-checkout DIR` must match the pinned head and exact Git diff.
With a checkout, `--evidence-scope=changed-only` is the default: newly fetched
source must be both a literal changed path and within the pinned config's
allowlist. Without a checkout the effective scope is `none`. Use
`--evidence-scope=configured` with a pinned checkout only when authorized to
send evidence from unchanged files: it uses the trusted config's
`advanced.context.symbol_context.allowed_paths` (or `**` when empty), like
hosted enforcement. Bounded discovery can read eligible imports and
conventional tests; it does not search all callers in the repository. No
reviewer/writer credential is passed to a provider. The result reports
**decision-stage** observations only unless you supply the optional native
gate facts below. Do not fill the
shadow arm's PR verdict from the stage proposal.

**Producing scorer-ready pairs automatically.** Include an optional
`native_gates` object in the same frozen snapshot: `pr_sha256, runtime_sha,
base_repository_id, head_repository_id, app_authored, open_review_threads,
qualification, carried_instances`. Use the real prior live-thread/scope read
for this head, authenticated numeric repo IDs, and instance digests for open
carried blockers. Leave thread state null when it has not been established.
The shared configuration file and these gate facts are included in the common
pair's policy digest. The evidence scope also binds both arms:
`evidence_scope_sha256` hashes the canonical JSON array
`[mode, sorted_unique_allowlist, sorted_literal_paths_or_null]` without emitting
the paths. Configured scope uses null for the literal-path restriction.
Use identical scope and checkout arguments for inspect and replay. Before
promotion, match the live trusted allowlist and verify the configured-scope
binding; a changed-only or no-source run cannot show scope parity. The score
reports eligible counts by scope. Keep scope modes separate in promotion evidence.
The inspect-only command returns `frozen_case`: add the
independently determined `clean_control` flag and use it in the cohort. After
freezing the cohort, the explicit replay returns `pair`; index it in
`capture.pairs` under the canonical digest of `frozen_case.binding`. The
discovery/off arm and shadow arm use the same frozen inputs. The shadow arm
runs the actual exception projection and native approval rules in memory; a
successful decision-stage approval with an unknown thread scan still projects
a whole-PR **hold**. At most one projected reviewer handoff is counted per
escalated head. A shadow failure is a hold with unknown dispatch evidence,
not an excluded head. No merge, actual write, or real native approval is
attempted. Without these optional facts the whole-PR verdict is null.
Do not retry ambiguous submissions or combine multiple replays as one run.

### Optional: capture a pre-decision shadow snapshot bundle

To assemble the checksummed inputs expected by `scripts/replay_clef_shadow.py`
without writing to GitHub, run `scripts/capture_clef_shadow_snapshot.py` against
a private output directory **outside** any repository checkout (created with
mode `0700`; symlinks are refused):

```sh
python scripts/capture_clef_shadow_snapshot.py \
  --repo OWNER/REPO --pr 123 --head-sha "$HEAD_SHA" \
  --config trusted-shadow.yml --output-dir /private/path/shadow-pr-123 \
  --primary-result pre-decision-primary.json
```

All GitHub calls use read-only `gh api --method GET` requests, or operators may
pass pre-captured offline files via `--base-sha`, `--diff`, `--intent-comment`,
and `--receipt-comment`. When any live GitHub fetch runs, the tool verifies
both `head.sha` and `base.sha` against the PR metadata; in fully offline mode,
`--base-sha` is an operator-pinned input that must match the PR's actual base
commit (and any `primary.transaction` present must match `base_sha`,
`head_sha`, `repository`, and `pull_request`). The tool validates a supported
hosted route with `decision.enabled: true` and `decision.verdict_mode: shadow`,
requires exactly one matching `pr_review_publish` `WriteIntentRecord` and
`CompletionReceiptRecord` pair for the pinned `head_sha`, normalizes the diff
to LF, and never stores raw provider traffic or secrets.

Only true pre-decision primary outputs are accepted: `--primary-result` fails
closed whenever `decision_pass` is non-null rather than stripping a
post-decision ledger record, and when `--primary-result` has no
`transaction` binding the caller must explicitly pass
`--attest-offline-coordinates` to attest it belongs to the pinned PR
coordinates. Alternatively, `--run-primary` runs an isolated
read-only primary review with `decision.enabled=False` on the pinned diff so
`primary.decision_pass` is genuinely `None` (serialized with `decision_pass`
omitted per `review-result.schema.json`). `finding_classification` and
`unresolved_carried_blockers` stay `null` unless explicitly attested; they are
never fabricated. Before exiting `0`, the tool emits `diff.patch`, `config.yml`,
`primary.json`, `snapshot.json`, and digest-only `bundle-manifest.json` (mode
`0600`) and immediately self-verifies the bundle with
`replay_clef_shadow.inputs(...)` (and `frozen_gates(...)` when `--native-gates`
is supplied).

### Enablement is a separate decision

Do not switch any repo to enforce until deterministic and installed-wheel
#245/#557 recovery and finding lifecycle suites pass, shadow-failure/timeout/
budget tests prove zero real-publication changes, and a genuinely blinded pilot
shows higher correct unattended verdicts and fewer manual touches **without an
increase in missed serious blockers**. Publish the denominators, selection
method, observed/projection distinction, and each unexplained serious miss.
Absent independent clean positives, missing labels, material unknowns, or
insufficient evidence mean **stay in shadow**. Start any separately authorized
enforcement on one repo and the same narrow tested PR class. No evaluation
result enables a setting, approves a PR, merges code, or substitutes for that
authorization.
