# Shared review work (experimental)

See [Review pipelines and customization](review-pipelines.md) for normal and
reply sequence diagrams, current storage bounds, lens behavior and configuration
examples. Unified evidence budgets do not expand those storage bounds.

`advanced.review_work.mode: unified` selects one deterministic evidence planner
and bounded executor for full discovery and tagged human reassessment. Existing
work routing is still the packaged default. This setting is separate from
convergence-policy selection and does not change provider qualification or any
approval gate.

This repository selects unified work in its root `.reviewsensei.yml` for both
full review and human reassessment. Hosted jobs read that setting from trusted
`main`; a PR-local edit does not change the live route. Keep this selection
through the [complete-evidence runtime rollout](review-runtime-rollout.md).
The packaged default remains separate from this repository's selected policy.

```yaml
schema: 1
advanced:
  review_work:
    mode: unified
    batch_diff_bytes: 262144
    batch_prompt_bytes: 262144
    max_total_output_bytes: 1048576
  resources:
    max_provider_calls: 8
```

The YAML values are preferred targets intersected with public, resource and
provider bounds. 256 KiB of diff is not a 256k-token model context window.
Unknown providers receive up to the configured prompt target, 256 KiB by
default ([ADR 0149](adr/0149-remove-unqualified-48k-prompt-ceiling.md));
reassessment responses remain at most 16 KiB. JSON escaping, finding text, instructions and
correction reserve count toward admission. A trusted library integration may
pass `ProviderCapabilities` after qualifying an exact provider/model and the
UTF-8-byte token upper bound, framing, output reservation and safety margin.
Operators can set a larger prompt target within the resource and public limits.
Only a trusted library integration can supply qualified provider limits, which
can further reduce the effective window. YAML and PR content cannot qualify a
provider or model.

The shared run envelope defaults to eight actual provider dispatches, two
transport retries, three primary output corrections and 600 seconds. Failed dispatches
consume calls. `advanced.resources.max_provider_calls` sets the dispatch cap for
both opt-in CLI routes, up to 64, and raises the unified chunk cap to match.
When Decision is enabled, the same setting derives its default call and time
allowances within the original review budget. See [Decision budget defaults](review-decisions.md#shared-review-budget).
`advanced.resources.review_deadline_seconds` sets the whole-review deadline, up
to 1,800 seconds; planning counts against it. Adapter output limits and remaining deadline are tightened per request;
adapter settings never expand. Deploy a runner that supports the new ceiling
before raising a GitHub repository's trusted policy above 900 seconds; older
runners reject it. Total prompt volume is bounded by `max_provider_calls`,
`review_deadline_seconds`, and per-batch `batch_prompt_bytes`; output accounting is separate from
per-batch admission, GitHub transport and durable ledger capacity.

## Planning and response space

Unified reviews default to a 256 KiB batch prompt and diff target. An explicit
prompt target can use up to the 4 MiB public ceiling and a diff target up to
1 MiB. A smaller caller or qualified provider ceiling still wins. The new
tracker honors an explicit prompt target above its usual 1 MiB window.
Hosted checkpoints default to 256 KiB. A smaller diff target splits work
inside each checkpoint so completed sibling batches keep their identity on
resume. A larger target expands both the checkpoint and the inner window
within the caller's ceiling.
The call and chunk plan follows the admitted review limit. Each discovery
stage can use remaining calls while reserving one opportunity per later
stage when possible. Work outside the admission window stays unprocessed.

[Stage allowances](explicit-llm-routing.md#operational-allowances) can tighten
the review budget. Pack verification candidates using complete prompts,
candidate IDs, citation hashes and available response bytes. Verification
and evidence follow-ups use the selected route's output allowance. They no
longer generate a token ceiling from the number of candidates or the size
of a follow-up. Compact summary length is a separate presentation constraint.

For unified reassessment, `advanced.review_work.assessment_framing_tokens`
defaults to 256 and `assessment_tokens_per_finding` to 512. Subtract framing
from the numeric allowance and reserve space for each whole decision. With
no numeric allowance, `assessment_planning_tokens` defaults to 2,304. This
planning value never adds a token field to the request. All three values
are configurable positive integers. A qualified provider limit, complete
response envelope, prompt and diff fit, 16 KiB response limit and 20-record
protocol still apply. A single finding that cannot fit remains pending with
`assessment-output-budget` when response space is the constraint.

Discovery prefers complete file records and may split oversized files into
exhaustive authoritative hunks. An oversized hunk can be subdivided between
whole unified-diff lines using the exact rendered request admission check.
No-newline markers stay with their source line; old/new line ranges are
recomputed without changing any body bytes. Every segment binds the canonical
source file, original hunk, source-body byte range, base/head and body digest.
The ordered segments must account for every original body byte before dispatch.
One shared allowance permits at most 127 bisections across all hunks and stages
in a discovery run. The original planning deadline applies before each probe.
An indivisible giant line, exhausted allowance or remaining context overflow
stays represented as unprocessed evidence; it is never shortened or summarized
into coverage. A hunk is reviewed only when all its segment requirements succeed.

Segment identities are deterministic. The existing authenticated work store
retains them and cumulative calls, bytes and deadline; replay does not spend
fresh calls for already accepted segments. The subdivision policy is part of
the work/cache identity, so a receipt from the previous policy is not reused as
a new-policy result. Ordinary evidence records keep their previous identities.

Reassessment requires complete current file patches for every finding path and
does not select guessed hunk fragments. Patch counts, syntax, conflicts and
enumeration are checked. The GitHub loader retains its 512 KiB response and
1,000-item bounds, tries pages of 100/50/25/5/1 entries, and permits no more than
64 HTTP reads, including snapshot fences, within 60 seconds and the remaining work deadline. A missing, truncated,
oversized or failed requirement remains pending.

The existing broader-discovery reply path uses this same subdivision mechanism
through `broader_service`. Segment observations do not constitute a complete
canonical-file reassessment decision and cannot clear an old finding. A complete
required file group that still cannot fit remains pending; the smallest safe
next step is a trusted qualified capacity contract or a separately specified
and validated aggregate assessment protocol. Increasing reply-source ingress
does not increase per-call context, total work or provider capability. Optional
document omissions still make the result partial even when every diff segment
was reviewed, and incomplete coverage never gains approval authority.

Aggregate reply evidence stays outside the 16 KiB conversation field. Each
accepted batch and finding is mapped to immutable exact-snapshot evidence;
publication revalidates citations, the source reply, base/head and latest
eligibility. Partial decisions clear only those exact known findings. Ordinary
chat limits, authorization, coverage, thread, blocker and qualification gates
remain in force.

V1 inventory serialization and finding identities remain intact. V2 readers
also accept explicit complete `required_paths` groups, bounded to eight paths
per finding, 64 unique paths, 20 findings and 24 KiB of inventory. Cross-file
decisions require citations for every related path. Normal publication still
writes v1; required paths are never inferred from prose. Existing work routing
refuses pending v2 groups rather than treating the primary file as sufficient.

Richer eligibility uses payload version `2.0` within the existing
`reviewsensei:eligibility:v1` envelope. The facts document remains version `1`.
Both versions are read strictly; richer requirements cannot be downgraded by
changing the version. Malformed or unsupported latest authority never exposes
an earlier clean result. Structural JSON/schema failures permit one bounded
correction per batch within the shared retry allowance; citation, rationale and
reserved-marker failures keep the batch pending without a semantic retry.

Unified batches may return up to four closed `context_requests`: an assigned
fingerprint (reply) or supplied path (discovery), `kind: joint|discovery`, up to
eight canonical changed paths and a concrete reason bounded to 512 bytes. The
host validates references and paths; prompt text cannot authorize arbitrary
file access. Joint work uses one expansion wave, the same planner/executor and
the original tracker. Compatible completed batches retain their evidence and
request identities. A second wave, unknown path or oversized group remains
pending. Newly widened pending requirements are persisted in v2 authority.

In hosted V6 unified discovery, `advanced.context.targeted_diff_evidence`
defaults to `true`. A batch can request evidence from a changed sibling file.
For example, a helper review can request its caller with
`"required_paths": ["src/caller.py"], "head_ranges": {"src/caller.py": [17, 20]}`.
The follow-up includes only those four head lines from the caller, together
with their head SHA, line numbers, content hash and parent patch hash.
Line numbers are one-based and inclusive. Each range must fit within one
verified changed-file hunk and span at most 32 lines. A path-only request
supplies the verified changed-file diff. Each path must
be a literal inventory entry. The request must fit the existing evidence,
prompt, output, chunk, call and time limits. Each batch earns coverage for its
own hunks. The follow-up can report findings on its assigned references.

The follow-up reuses already verified PR diffs from memory. Hidden and
secret-like paths, recognized token patterns, generated mirrors, unsupported
changes and incomplete diffs are ineligible. A configured symbol-context
path allowlist further restricts the eligible paths, including the old name
of a rename, even when symbol lookup is disabled. Changes to those rules
invalidate the targeted evidence policy identity. Unchanged-source lookup
follows its separate trusted-base symbol policy. The approved index stays in
memory for the run. Each follow-up renders the selected evidence within its
batch limits and charges it against the original aggregate budget.
Independent scope requests can go in separate batches. When two completed
primary batches request the same sibling for their own assigned reference
hunks, the runner keeps the exact origin of each request instead of requiring
both sets of reference hunks in one request. Every request keeps its full
approved companion evidence. A single relationship that requires the whole
sibling or an explicitly requested whole reference stays pending if it
cannot fit. Clean answers on separate fragments cannot settle that request.
The model's `kind` label does not certify independence.

### Primary output corrections

A repairable primary response can receive three corrections after the initial
attempt, for up to four model responses. An invalid fourth response leaves
the work incomplete. This applies to legacy primary stages, unified discovery
and the final targeted evidence request. A transient transport failure has a
separate allowance of up to two retries. Reassessment, chat and Decision
requests retain their own policies.

The three corrections are shared by work using the same tracker. Packed
hosted v6 plans retain the count across batches and restarts. Historical
legacy batches can have separate trackers. A tighter retry setting of zero
or one still applies. Each dispatch costs a call and input bytes, including
failed attempts. The original deadline, output allowance and provider
window still apply. A reserve can fund a correction but cannot reset the
correction count. Rejected text never enters a correction prompt or log.

Targeted discovery can repair an invalid request kind or reason only when
the host can verify every original selector. The count, references, paths,
exact line ranges and known kinds must match. The runner fetches no evidence
from a rejected request. Malformed fields or ambiguous selectors still stop
the batch. A denied path can use an eligible alternative under the existing
scope rules. Approved paths and ranges remain mandatory.

A finding on a borrowed sibling can be corrected only within the original
assignment. Each response is checked against the same anchors. The final
evidence request cannot open another context wave. Unmet obligations,
missing evidence and unfunded corrections keep the review incomplete
and withhold automatic approval.
Set `advanced.context.targeted_diff_evidence` to `false` to use only
the original batch scope.

### Hosted discovery prior findings

For exact-wire hosted discovery, sizing and execution use the same applicable
prior findings for each batch, including verified rename aliases. Required
fixes and human decisions retain their existing bounded instruction snippets.
Optional historical prose is not repeated in each request. Request metadata
keeps its bounded scoped IDs, and every original finding instance and full body
remain available to hosted verification, output, and reconciliation. Omitting
optional prose never closes a finding or releases a required obligation.

A broader discovery request remains a separate mode. A trusted library host may
provide `broader_service` to `reassess` and receive its full `ReviewRun` in
`HumanAssessmentWork.discovery`; this consumes the same remaining envelope and
cannot recursively expand. Omission from that result does not clear the old
human inventory. The hosted controller publishes its new full result through the normal review
publisher only when trusted automatic-review policy is enabled. It retains the
exact prior finding identities and resolutions, unions newly discovered findings,
and preserves blockers, incomplete coverage and missing qualification. The new
result marker includes the source assessment authority digest; replays reconcile
that exact continuation and consult latest persisted eligibility. Current reply,
base/head and authority are checked again before mutations. Oversized combined
inventory or review framing fails before publication; incomplete discovery leaves
the request pending. A clean broader result cannot clear an omitted old finding.
The CLI requires explicit `github-reply --enable-broader-review` plus unified
mode, trusted automatic-review policy and writes. It uses configured stages,
categories and provider routing; no live hosted policy is enabled by this change.

`WorkRecoveryStore` is an optional host-owned v2 diagnostics store. Pass it via
`ReviewService.run(work_recovery=...)`, `reassess(recovery=...)`, or the hosted
composition seam. It requires an explicit private directory, a host-supplied
HMAC key of at least 32 bytes, and `artifacts="diagnostics"`. Its default is
`artifacts="none"`, which creates no directory and performs no reads or writes;
hosted use also requires the existing artifact flag. Both CLI entry points accept paired `--work-recovery-dir` and
`--work-recovery-key-file` options only in unified mode with diagnostics enabled.
The key file and directory must be private to the current user on POSIX; symlinks
are refused. No automatic key, new environment setting, artifact upload or
deployment is introduced.

The authenticated artifact retains exact evidence and normalized validated
receipts, not prompts or raw provider responses. It is sensitive diagnostics,
bounded to 2 MiB per artifact, eight artifacts/8 MiB per private run directory,
32 directory entries, six-hour default/24-hour maximum
expiry, atomic private-file writes, and the existing explicit seven-day hosted
artifact-retention policy when an operator separately uploads it. Nothing is
added to the session ledger. The host owns cleanup and should allocate one
private directory per run; expiry prevents reuse and does not delete files.
Oversized artifacts fail rather than truncate.
Authentication, full plan/evidence/source/policy identity, current semantic
validation, provider/routing request identity and expiry are required for reuse.
Consumed calls are saved before dispatch; cumulative bytes/retries and elapsed
wall time survive restart, so interruptions cannot mint a new deadline or call
allowance. Terminal rejected batches remain pending on restart; only interrupted
dispatches may resume. Restart also preserves the original retention expiry. The host supplies a
trustworthy, nondecreasing aware wall clock for age/expiry. Saved elapsed duration
plus wall-clock checkpoint age is rebased onto one local monotonic tick, preserving
the larger current duration; clocks need no common origin. A clock before the
saved timestamp rejects reuse. Persisting a prior monotonic origin would not be
portable across restarts.
Retained completed work may be republished after inference time is
exhausted only through the existing current-source/head/eligibility gates.

Deploy compatible readers before opting in. Unified transaction contexts add a
hashed work-policy identity; old readers reject that extension. Keep v2 writers
disabled until every reply/finalization reader supports them. Rollback stops
new writers and selects existing routing on compatible readers; preserve any
reader needed for durable records. Never reset a ledger, erase pending findings
or fall back to older eligibility to make an incompatible record usable.

Run `python scripts/check_review_reader_compatibility.py` from a checkout with
the immutable v0.6.16 commit `5a121dfe39fb978c7d71def0d08dc570aad83f1d`
available locally. CI fetches that exact commit before running the gate; a shallow
local checkout needs `git fetch --no-tags --depth=1 origin 5a121dfe39fb978c7d71def0d08dc570aad83f1d`
first. The gate fails when that source is unavailable; it never skips or
substitutes a newer reader. It compares that exact source and
the upgraded reader without network or worktree mutations. The old reader treats
trusted session comments over 16 KiB as missing; the upgraded reader recognizes
oversized terminal markers as integrity failures and refuses initialization.
Quiesce older readers/writers before expanded records exist. Old-reader rollback
is unsafe after such writes, independently of unified prompt evidence budgets.

The reusable hosted workflow uses one PR-scoped provider lane for full reviews,
replies and commands, including hosted/local backends, with cancellation disabled.
Replies keep distinct workflow-level identities. GitHub may replace queued jobs
because its concurrency group has one pending slot; replaced work grants no
assessment decision and stays pending. This is serialization, not a durable FIFO.

When upgrading or rolling back the reusable workflow, pause admission and let
queued and running provider jobs finish before switching workflow revisions.
The old `reviewsensei-provider-reply-<repo>-<pr>` group becomes the shared
`reviewsensei-provider-review-<repo>-<pr>` group. GitHub does not serialize work
across those two keys. Include delayed jobs, command/review/reply entry points
and both hosted/local backends in the drain; a consumer still pinned to the old
workflow can otherwise overlap a new run. Resume admission only when the active
entry points use the same group key. Keep current-head/source/eligibility fences
enabled throughout. This is a rollout prerequisite, not a migration performed
by this implementation.

Provider quality/capacity qualification, hosted pilots and any default or
consumer rollout remain separate phases. Broader publication and recovery need
the explicit trusted opt-ins described above. See [ADR 0067](adr/archive/0067-shared-review-work-mechanics.md).

## Optional hosted call reserve

Use a compatible v6 runner before adding this setting to trusted configuration.
The following example authorizes 64 primary calls plus up to 32 extra calls
when needed.

```yaml
schema: 1
advanced:
  review_work:
    mode: unified
  resources:
    max_provider_calls: 64
    provider_call_reserve: 32
```

The reserve accepts integers from 0 to 32. Omit it to keep the existing
hard cap. Only new hosted plans with separate primary accounting can use
it. Direct CLI and legacy reviews keep their existing limits.

With this example, call 65 uses the first extra slot and call 97 is refused.
The GitHub Actions summary warns when extra calls are used. Failed attempts
and retries each consume a slot. A restart keeps the charges. A separately
requested remaining-work window cannot grant another reserve.

A reserve cannot override a provider rate limit. Transient rejections can
retry within the original retry limit and deadline. Timeouts retain unknown
output charges. Permanent errors, invalid evidence and exhausted byte limits
can still stop the review. See [ADR 0150](adr/0150-hosted-provider-call-reserve.md).
