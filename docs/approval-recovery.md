# Reaching approval with bounded recovery

Version applicability: the durable decision snapshots, remaining-coverage windows,
metadata phases and progress diagnostics below were published in **core 0.8.12 /
hosted 0.3.13** from signed source
[`c80d1983`](https://github.com/malsabbagh/review-sensei/commit/c80d19837f7bc3ac90a54fb8184638443628b7b6).
Publication does not update an installed workflow. Confirm both installed Python
versions and the qualified signed `v5` source in the release/activation receipt;
do not infer activation from a checkout or a green workflow. The remaining-work
route also needs a compatible caller, as described below.

Hosted **0.3.14**, paired with the unchanged core **0.8.12**, adds operational
failure observations and a registry-only core installation contract. Its signed
workflow source is
[`41792ec8`](https://github.com/malsabbagh/review-sensei/commit/41792ec89afb092c4b8ad0ad6816fba945ab551f).
These additions do not supply missing review evidence or guarantee automatic
thread cleanup or native approval. Check the activation receipt and installed
versions before expecting these diagnostics from `v5`.

Hosted 0.3.12 / core 0.8.11 still use the embedded decision ledger and can reach
its byte limit. Never reset a session or discard decisions to get past that limit.

## Choose the operation from the retained evidence

V6 ledger readers and write readback treat LF and CRLF as physical record
boundaries. Unicode line and paragraph separators inside a valid JSON field are
part of the original record. This framing applies to ledger markers, not
ordinary review prose or diff text. JSON escapes control CR characters in
field values; an escaped field is not a physical newline. The marker bytes,
canonical digest and App-authorship checks remain unchanged. If an older runner reports a malformed marker for
such a record, check the exact runner revision before retrying. Do not edit,
replace or discard a historical comment; truly malformed or unverified
records still hold.

A short GitHub throttle while reading the PR ledger retries the affected page.
With a verified saved checkpoint and confirmed token clearance, the running
v6 job can wait up to one hour and resume once under a fresh lease. The claim
is recorded separately on the PR.

For a saved checkpoint beyond that window, the original Actions job summary
links to the run and shows the earliest retry time in UTC. If a complete
review result was saved and **only GitHub delivery or reconciliation remains**,
use **Re-run job** on the v6 job in that same run at or after the time shown.
[Re-running a specific job](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#behavior-of-reusable-workflows-when-re-running-jobs)
keeps the original callable revision even if its tag moved. A new dispatch or
`@reviewsensei verify` does not replay that checkpoint.

The time is an admission threshold, not a new review budget. Beyond the
automatic wait window, **unfinished inference still hits its retained deadline**.
Do not rerun that job expecting it to finish the missing batches. When GitHub
would not confirm the checkpoint or the prior token could not be cleared,
inspect the original run's diagnostic before retrying; a visible PR comment
alone is not proof that the retry is safe.

With a completed v6 review, `@reviewsensei verify` checks its delivery receipt,
base commit, trusted policy and configuration before applying the current head's
maintainer decisions. A changed base, policy or configuration starts fresh
verification. Missing evidence withholds approval. Fresh verification can start
model calls. For an open, non-draft fork PR targeting a non-fork base
repository, automatic `pull_request` reviews are skipped, so a maintainer
(`admin`, `maintain`, or `write`) triggers review from the default branch using
`@reviewsensei review` (or `@reviewsensei review commit <40-hex-sha>`,
`@reviewsensei rescan`, or `workflow_dispatch`) (ADR 0154).
The workflow outcome
reports the review check in `check_conclusion`, a confirmed native approval in
`approval_review_id`, and withheld or uncertain finalization in
`post_delivery_diagnostics` and the Actions step summary.

For an older inline thread without a finding marker, v6 checks the original App
review, its write intent and receipt, and the finding at its original location.
An unverified match, an open blocking finding, or a pending human decision
withholds approval. After a lost approval response, the active writer reads back
the exact App approval and records its receipt, or holds the unresolved intent.

GitHub can retarget a prior approval's REST commit ID after a push. When
replaying an approval, v6 binds the original App-authored body to the repository,
PR and full head. A proven earlier-head approval does not consume the current
head's publication slot. An unbound App approval holds publication even if the
REST commit names another head, since that field can change in either direction.
A body bound to this head whose REST commit disagrees also holds. A previous
approval superseded by a newer native App verdict is not current, even when its
original receipt is still valid. A completed receipt can therefore coexist with
an unconfirmed native verdict. A supported verification rechecks that verdict
without submitting the approval again. A successful check alone is not approval.

A new v6 review with verified text coverage may prove an individual prior App
thread fixed even when Decision API work stays incomplete. The proof compares
the original full finding and its current related claims against added lines
on the same path. The publisher verifies the original native thread, the
current review receipt and the unchanged head and base before resolving it.
This does not clear a current finding, waive coverage or human decisions, or
make the partial review eligible for approval. Existing partial receipts do
not acquire this proof retroactively.

- A normal review performs analysis. Resolving a GitHub thread by hand does not
  itself trigger a new workflow or prove the finding was independently fixed.
- `review status` inspects the saved review without starting analysis.
- With authenticated complete current review evidence, `verify` reloads decisions
  and reconciles approval and thread cleanup without model calls. This includes
  an otherwise complete review whose saved Decision receipt and exact-head
  human dispositions already satisfy the normal settlement checks. Verification
  rechecks the original evidence and native gates without changing the saved
  receipt. A partial result that cannot be settled, or a missing complete
  current review, can still trigger fresh bounded analysis; unauthenticated
  evidence is not accepted.
- `review continue` unpauses a review or admits the separately authorized bounded
  failed-attempt window. It does not currently mean “review every remaining file
  of a published partial result.”
- `review` (or alias `rescan`) requests fresh bounded analysis. It deliberately starts from the full
  current snapshot rather than silently trusting a previous partial analysis.
- A retained media receipt follows the original media command's supported replay
  path. Preserve the original human source event and inventory. Do not fabricate
  a new confirmation, treat media as text analysis, or repeatedly rescan it.
- A saved review that already contains file and hunk coverage can be replayed
  with `@reviewsensei verify` after the media confirmation. That replay reuses
  the saved evidence and does not start a model call. Confirming media does not
  grant a general coverage waiver, and it does not clear an incomplete decision,
  a failed analysis stage, a blocking finding, a pending human decision, or a
  mismatched head, base, or inventory.
- If every batch finished and media was confirmed, but the saved review has no
  file and hunk coverage, approval stays withheld. `@reviewsensei verify` cannot
  invent that evidence. It can rebuild coverage only when the saved plan and
  batch outputs independently prove the same inventory and every reviewed hunk.
  Saved batch plans do not store the split-hunk fragment map. Without that
  map, fragment ids do not prove the parent hunk, so status withholds approval
  and asks for `@reviewsensei rescan` rather than `@reviewsensei verify`.
  When the proof is missing, malformed, or incomplete, `rescan` is the
  authorized fresh review. Status says which step applies.

```text
@reviewsensei review
@reviewsensei review status
@reviewsensei verify
@reviewsensei review continue
@reviewsensei rescan
```

Check the resulting diagnostic before choosing another operation. A successful
workflow can truthfully report that approval is withheld.

For v6, mentions and commands are authorized by the authenticated GitHub user
identity (`User`, non-bot) and repository permissions, regardless of whether
GitHub sets `performed_via_github_app` on a user-authorized comment.

A historical mention hold with exactly `retained_mention_result` can be scoped
past only when its authenticated owner matches, it has no provider-call
uncertainty or analysis writes or intents, and every generation through a later
authenticated owner has exactly one owner on the same PR slot. That last owner
may be earlier than the coordinator's current generation if the current run
stopped before writing its owner marker. A missing intermediate owner, unknown
charges, mismatched owners and native write
obligations still hold. This reconciliation preserves the old marker and
accounting; it does not establish a current-head review or approval.

## Read a v6 GitHub review

The analysis review opens with its status (such as **Action needed**,
**Analysis complete**, or **Partial review**). **Reported here** counts the
findings in this review, grouped into required fixes, required decisions and
optional findings. **Carried forward** lists outstanding fixes and decisions
from earlier reviews, and **Coverage** reports how many files have unreviewed
changes when any remain. **Review notes** follow the overview in a GitHub
**Note** callout (`> [!NOTE]`); longer notes keep the opening preview visible
and fold the remainder into a collapsible **Read full review notes** block so
findings remain scannable. Unsupported text ranges appear in a **Warning**
callout (`> [!WARNING]`) before the findings. A **Partial review** status or
**Coverage** line indicates unreviewed changes even when **Reported here**
reports zero findings.

Finding section headings pair color or direction indicators with explicit text
labels for accessibility: **🔴 Required fixes**, **🟣 Required decisions**,
**↪️ Carried-forward required fixes**, **↪️ Carried-forward required
decisions**, and **🔵 Optional findings**. Each finding also shows its
disposition and any reported severity, lens and fix effort. An optional test
finding has the following labels in the review body.

```text
[ℹ️ optional] [🟡 severity: medium] [🧪 lens: Tests] [🔹 effort: small]
```

On a changed line, the same finding has this heading.

ℹ️ **Optional finding** · 🟡 medium severity · 🧪 lens: Tests · 🔹 effort: small

🔧 **Required fix** and 💬 **Required decision** identify findings that need
action. A required fix can also need a human decision. Inline findings can include
an evidence reference or a suggested next step. GitHub shows **Approved** in a
separate native review when ReviewSensei grants approval for that commit.

Top-level v6 reviews (`github_overview_v3`) end with a **How to respond**
**Tip** callout (`> [!TIP]`) listing common discussion, status, verification,
rescan, and maintainer override commands, plus a collapsible **Command rules**
block. On oversized reviews that split into linked **Detail Comments**, that
footer continues in the linked detail comment(s). Historical
`github_overview_v1` and `github_overview_v2` envelopes retain their original
layout for exact receipt replay.

An oversized result uses bounded, linked **Detail Comments** for the remaining
prose. Each continuation belongs to one review, exact commit and numbered
position. The native **Commented** review is published only after its parts are
confirmed. On retry, existing parts are reused only when their original GitHub
comment ID, App author and exact body still match. A missing or edited part
holds delivery (`v6_review_detail_unverified`), and invalid parts after delivery
withhold new approval, thread resolution and body-based prior-finding clearance
(prior findings are retained rather than silently cleared)
(`approval_review_details_unverified`).
Earlier receipts are retained; an incomplete set is not replaced by a short
summary or by an older review. The links are for navigation, not a separate store.

### When Decision needs evidence from a later batch

A finding never sent because its full-file evidence spans multiple batches can
be assessed after those batches finish and their evidence is verified. Waiting
for discovery does not spend the remaining Decision-stage time. The origin
record keeps the inline cutoff in `absolute_deadline_ms` and the outer cutoff
for never-sent work in `deferred_absolute_deadline_ms`. Older records without
the latter field keep their shorter inline cutoff. The window checkpoint fixes
its own `absolute_deadline_ms` once, using the smaller of the remaining
Decision allowance and the original whole-review window. A restart cannot
renew it. If that deadline passes while saving a verification intent, the
zero-call outcome does not set `verification_called` or authorize a retry.
The finding stays unresolved and approval waits for verification.

### When v6 cannot reassess a pending finding

A human reply cannot clear a finding without its complete current diff. If the
runner reports `v6_reassessment_diff_unverified`, at least one required file's
changed text was unavailable. If it reports `v6_reassessment_diff_does_not_fit`,
the complete evidence did not fit one reassessment request. Neither starts
inference or clears the finding. For a true size limit, review smaller changes
or use the existing explicit maintainer process after inspecting the evidence.
Replaying a saved assessment does not spend another model call; a changed head
or base does not reuse it as current evidence.

For a multi-request reassessment, compare these two workflow outcome fields:

- `model_calls_started` counts calls in **this run**.
- `operation_model_calls_total` counts calls for the **original reply**. If one
  piece finished and the deadline expired before the joint decision, expect
  **1** on the original run and **1** on replay, with zero new calls. No finding
  is cleared, skipped or marked visited from that piece.
- If the process died while a call was in flight and no outcome was saved on the
  PR, the total is **unknown**. The same reply holds instead of paying again.
  A validated, saved joint decision can be delivered without repeating inference.

Only a matching App-authored result or an authenticated, writer-bound hold with
a confirmed charge proves the count. Older holds without that charge cannot
establish it. A hold from a different writer is not evidence about this charge;
contradictory or malformed counts from the bound writer report **unknown** rather
than choosing one. A hold is never a decision or permission to resume inference.

## Inspect a hosted workspace

In a runner that includes [#867](https://github.com/malsabbagh/review-sensei/issues/867),
set `SENSEI_DIR` to the job's disposable workspace or pass `--sensei-dir` to
`review-sensei-github v6-run`. After a review releases its lease, the runner
reads the PR ledger, native reviews and check with the workflow reader. It
records batch counts, finding identities and effect IDs without copying review
prose. The extra reads share the workflow's GitHub read budget. Leaving the
workspace unset skips this observation.

A true `current_approval_valid` describes the observed head at that time.
Inspect the latest native verdict again before any merge. If PR or
coordinator reads fail, use the last successful projection if one exists.
The `check_readback` field distinguishes an absent check, a mismatched ID,
an unbound receipt and an inconclusive scan. An unreadable or conflicting
scan sets `check_scan_inconclusive`. Approval needs a matched successful check.
A disposition can match the projected head while `active_for_head` is false
after a push. Inspect `matched_projected_head` for that historical binding.

Other effects and runs without a released review lease, PR slot or admitted
reader write an `outcome_summary` with a diagnostic explaining why. The
summary has no current approval evidence.

```sh
review-sensei-github workspace offline-status --sensei-dir "$SENSEI_DIR" --run-namespace "$RUN_NAMESPACE"
```

The offline result reports age, has no approval authority and holds further
work. The native recovery process can reconstruct a fresh job from authenticated
PR records after the local directory disappears. The workspace does not
authorize resubmission, a new provider window or a GitHub write.

## Read v6 batch checkpoints

Proposed [ADR 0167](adr/0167-bounded-maintainer-state-records.md) makes new
maintainer-state comments incremental. Read the complete authenticated comment
history to reconstruct decisions; the latest comment alone may contain only
the most recent command. Older cumulative records remain valid. A missing
historical record cannot be replaced by a new command or a copied reason.

A push starts a review of the full merge-base-to-head diff. Checkpoint comments
show the batch plan, saved coverage and incomplete attempts. The hidden marker
keeps the exact machine-readable record. Its digest also validates older
marker-only comments. An intent used to bind a native GitHub writer retains its
standalone marker format. A receipt that already fills the comment size limit
also keeps its original marker when it cannot be split.

When unified discovery returns an accounted partial result, the batch attempt
saves its validated findings, reviewed and pending hunks, resource counters and
a reason code. `unknown` means the runner could account for the response but
received no recognized cause. The hunk indexes refer to that batch's exact
diff, including any planned sub-hunks. A shared file can have hunks in several
batches.

The runner dispatches independent batches before returning to unfinished hunks.
It uses the existing call, chunk, byte and time allowances. Transient errors
receive bounded backoff when time and a response allowance remain. A lost
response keeps its byte reservation across stages. If validated output exceeds
the summary limit, the runner can request a shorter summary with a lower token ceiling.
A retry that makes no verified progress saves the checkpoint
for a maintainer's `@reviewsensei review remaining` request. Publication and
approval require complete required coverage.

The App saves checkpoint parts before writing the v1 batch attempt that identifies
them. A runner rolled back to an older reader can read the incomplete attempt and
its call charge. Hunk-aware plans include a format identifier so an older runner
holds before spending a remaining-work grant. An existing whole-batch plan keeps
its original recovery behavior when the runner is upgraded.

A new remaining-work window replenishes the number of chunks each stage may run.
It preserves the batch's verified hunks, any shorter-summary requirement and
whether its single context expansion has already run.

An accounted analysis stop applies to its snapshot. A push creates a new review
with a fresh inventory and budget. A repeated command on the same incomplete
snapshot reports its checkpoint. An authorized full rescan or full manual
dispatch reviews the entire snapshot again. A repeat of that same request
uses its own checkpoints. A maintainer can explicitly request a new
remaining-work window for a verified retained plan. It reuses completed
batches and funds only the missing coverage inside unfinished ones. Each batch
follows its most recent verified outcome. A failed full rescan of a previously completed batch keeps
that batch incomplete until a later review completes it. A missing remaining-work plan or a
spent call budget also leaves the next push eligible for a full review. Ambiguous writes,
unknown accounting and an existing coordinator `HOLD` follow writer recovery.
A token-cleared ownerless `v6_lease_hold` or continuity hold can re-enter write reconciliation only
when the coordinator authenticates the immediately preceding owner retained in
its slot and matches its stored owner digest, there is no reservation or escrow,
the PR has moved to a new head,
the base repository is unchanged, and the current generation has no unresolved
intents. The slot's run and head fields describe the ownerless current
generation, which may differ from the inherited owner's. A missing anchor, an
uncleared token, an active reservation, or ambiguous writes keep the hold.
The historical call ledger is preserved.
A historical zero-call mention or reassessment hold can also remain after an
internal ownerless generation. Read-only takeover may treat that old hold as
superseded only when exactly one owner generation is missing, the immediately
following authenticated owner has an ordered native review intent and completion
receipt bound to the same App-authored review visible in GitHub readback, and the
missing generation has no PR-resident write, hold or provider dispatch record.
The old hold is retained; any other gap or unmatched native effect still blocks.
This does not approve findings or restore missing coverage.
A legacy partial marker records call counts but cannot prove that a response
was accounted for. A maintainer pause continues until a maintainer resumes the PR.

### Interrupted result publication

A saved batch is not a published review. If the workflow reports
`ambiguous_write_outcome` with `result_persistence` (and, on newer runs, a
`result_witness:v1` digest), do not edit the hold, post an approval, or reset
the coordinator. A timed-out comment POST is not proof that GitHub rejected it.

On a caller containing the publication-recovery change, a maintainer can
request **one** `@reviewsensei review remaining` on the unchanged head. When
the prior writer can safely relinquish the slot, this checks the original
result against its plan, the current inputs and the authenticated GitHub
records. A complete original result can be reused. In supported cases, the complete
set of saved batches can be reassembled **only** when the rebuilt result matches an
authenticated commitment and the original accounting is known. This route
requires explicit zero post-batch charges; unknown or nonzero charges stay on
hold to avoid double-counting. Older multipart
fragments can provide a payload commitment; a lone historical zero-findings
batch is not one. Post-batch decisions and carried findings must not be guessed.

A qualifying continuation stores a distinct checkpoint, retains the original
review content, and enters normal native publication with zero new model calls.
It does not change the verdict: a retained blocking finding still blocks.
Only a matched native intent and completion receipt settle the predecessor.
Pre-witness multipart fragments can prove a complete aggregate — including
carried-forward prior findings — when every saved part matches the rebuilt
payload byte-for-byte. Existing holds for other effects remain.

When a proved pre-intent `result_persistence` hold (verified owner/plan,
accounted batch dispatches, known provider calls, zero unconfirmed deferred
decisions, and no native `pr_review_publish` intent or receipt) cannot be
recovered by `review remaining` — either because it is a pre-witness hold with
no saved root, manifest, or result parts, or because the PR head, base commit,
policy, or configuration changed — an explicit maintainer `@reviewsensei rescan`
(or a new commit push) can supersede the hold and run a fresh review while
retaining the original hold and call accounting. Same-head holds that remain
recoverable on unchanged scope still require `review remaining`. Source merge
does not update a pinned Action or verify a historical pull request.

With an accounted `v6_batch_unverified:<reason>` stop (for example
`v6_batch_unverified:deadline_exceeded` or `v6_batch_unverified:invalid_provider_output`,
excluding `v6_batch_unverified:unknown`), the batch stopped before producing verified
coverage. A push to a different head (or a same-head explicit full rescan) can start
a full review when the old App-authored plan accounts for every dispatch,
the partial attempt matches the HOLD, and the writer reconciles its GitHub
effects. The HOLD's `missing_evidence` must contain exactly
`batch_attempt:<batch_id>:attempt:<attempt>:calls:<provider_calls>:status:partial`.
The old operation must have a `partial` attempt with those values and the same
`v6_batch_unverified:<reason>` diagnostic. Each dispatch in that operation needs a matching
charged outcome on the same plan. Its GitHub comment ID must precede the outcome's
comment ID, which must precede the HOLD's. A missing or out-of-order record,
`v6_batch_unverified:unknown`, or two-element masking keeps the HOLD in place. The PR
retains the old HOLD record and call history. Previously published open findings still
apply on the new head.

In unified discovery (unreleased), a single complete Markdown code fence with
the `json` label or no label around a JSON object no longer consumes a retry.
The full response still counts toward byte limits, and the same stage and
evidence rules apply inside the fence. A malformed fence or invalid JSON can
still report `json_decode_fenced`. A finding anchored to a borrowed sibling
instead of its assigned diff reports `targeted_finding_out_of_scope` and
leaves coverage incomplete. Neither diagnostic identifies the raw response.

When read-only analysis fails without a more specific diagnostic, the Actions
summary names the stage, for example `v6_read_only_analysis_failed:merge_base`
or `v6_read_only_analysis_failed:prior_findings`. A run that stops during
preparation reports zero model calls. Earlier V6 runners emitted only
`v6_read_only_analysis_failed`.

Completed batches retain each finding’s proposed and effective blocking flags
and whether it needs a human decision. If an older checkpoint omitted these
fields or a retained value is invalid, verification reports
`v6_batch_findings_unverified` with the affected batch output ID and withholds
publication. A separately authorized full rescan can review that snapshot again.

The same diagnostic can identify an assembled review by its result or manifest
ID. A saved review can support a new check or approval when its authenticated
payload records that the writer assembled it from classified inputs. This also
applies to an empty selection. Verification preserves an earlier review and its
publication receipt when that evidence is missing.

For a partial review, accepting coverage uncertainty or confirming eligible
media satisfies only the coverage requirement. The runner still checks the
saved finding classifications before issuing a passing check or native approval.
Media confirmation applies only when the saved manifest shows the remaining
files are eligible non-text coverage and the text hunks were actually reviewed.
A general coverage waiver is a separate command and does not record media
acceptance. An old result that omitted the manifest stays ineligible until
replay can prove the hunks from authenticated batch records, or until an
authorized fresh review records them.

An open inline from an earlier review can still hold native approval after the
current check passes. The runner matches its original review, commit, line, side
and published text to a receipted, classified finding. A historical advisory
marker without that evidence produces `approval_thread_classification_unverified`
and keeps the thread open. An authorized finding disposition for the current
head can clear the matching thread. A human reassessment clears only the
identified human decision.

If multiple open threads match one original finding, none can inherit a clean
rescan's proof by that match alone. Each keeps its own classification. A
verified advisory can stay open during approval. A required fix still blocks
unless an applicable disposition clears it.

A conversational inline reply is not a finding disposition, even if its text
agrees with the maintainer. The v6 runner can verify an inline reply (for both
mentions and commands) when GitHub omits App attribution on
`pulls/{pr}/comments` by matching the exact reply and parent thread to the
durable `WriteIntentRecord` and checking the immutable bot identity on that
App-authored intent. If a response was lost, a listed candidate must still pass
the broker's by-ID readback; conflicting or duplicate evidence remains on hold.

V6 `command` replies (`inline_reply` and `issue_reply`) persist a durable
`WriteIntentRecord` before posting and a `CompletionReceiptRecord` after
confirming the reply, binding `operation_id`, `target_location`,
`target_digest`, `payload_sha256`, and `github_effect_id` with the trailing
`<!-- reviewsensei:v6:effect op=... sha256=... -->` marker. On retry after a
lost receipt, the runner reconciles the existing authenticated comment and
persists the missing receipt instead of posting a duplicate reply.

## Continue a published partial text review

The following operation requires core 0.8.12 / hosted 0.3.13 or a compatible later
pair, the qualified activated reusable runner and an updated caller. Updating `v5`
alone cannot update an installed caller's embedded trigger parser. Inspect the
caller with `review-sensei-github setup --help` and its supported migration flow;
preserve custom runner labels, pins and secrets. The migration diagnostic names
`remaining_coverage_routing` when this route is missing. Do not run the command
against an older installed caller and interpret its discussion reply as analysis.

```text
@reviewsensei review remaining
@reviewsensei review remaining commit abc1234
```

Replace `abc1234` with the current PR head or its 7–40-character prefix. Each new
standalone human comment buys one normal bounded analysis window. It reloads the
exact published partial artifact and reviews only pending reviewable text while
retaining prior findings. Check the resulting coverage and publication receipt
before submitting a new window. A retry of the same source event does not buy
more inference; recover its retained publication first. Manual workflow dispatch
may select `review_remaining: true`; do not simultaneously select full rescan.

Productive windows that strictly extend the same finite coverage inventory and
carry trusted bounded-execution evidence do not consume the failed-attempt
allowance. They do not reset counters, extend one request's budget, accept any
finding or grant approval. Failed/unknown dispatches and no-progress windows
still count. Exhausted genuine failures require the separately authorized
`review continue` mechanism; requesting remaining work cannot bypass it.

A changed base/head, policy/configuration, provider/model, budget or source
requires establishing compatible current evidence first. Missing/corrupt parent
artifacts refuse instead of silently reviewing from the beginning. If a single
atomic unit cannot fit or progress stops, repair the identified configuration or
evidence issue. Fresh rescan remains a separate deliberate operation. Text
coverage does not replace media/human assessment or independent approval gates.

Complete file and hunk counts can coexist with a partial review. For example,
incremental reconciliation keeps the result partial when older findings cannot
be uniquely matched to current evidence. Finding overrides do not establish that
the older concerns were fixed, and remaining-text analysis has no work to schedule
if every text unit is already reviewed. Inspect the retained result and baseline
before choosing a new operation. For confirmed prior-finding uncertainty, the
existing full rescan starts a fresh bounded review without that incremental
baseline:

```text
@reviewsensei rescan commit abc1234
```

Replace the prefix with the current head. Reconcile that one operation before
requesting another. A full rescan can discover new findings or remain incomplete;
it does not waive evidence requirements or guarantee approval. This full-rescan
route is already available in core 0.8.11 / hosted 0.3.12.

When a later commit arrives, a clean full rescan can keep an earlier partial
finding from reappearing. The original inline thread must match one recorded
finding on the rescanned commit, base, trusted review policy and trusted
configuration (including stage configuration). The App's latest review pair on
that commit must still show a complete, finding-free rescan and its approval.
Both writes need matching receipts and the same recorded coordinator owner.
A review ID can be assigned before submission. The App's submission times
must place the original strictly before the rescan. A new rescan approval commits the digest of its confirmed review receipt and
the exact open partial-review thread roots it superseded inside the native
approval body and receipt (and mirrors them in the approval intent ID). Policy
and configuration bindings are likewise committed inside the receipted
`findings_payload` (`review_binding` / `exception_binding`). A thread
that was resolved during rescan approval and reopened before the next push, or
whose trusted policy or configuration cannot be verified from receipted
evidence to match, stays open.
If GitHub gives the rescan and approval the same timestamp, only that exact
link can establish the order of those two writes. A legacy pair with tied
times, a third tied review, a mismatched link or a missing time keeps the
finding open. An App
verdict with no valid commit ID prevents reuse of historical approvals.
A dismissed approval, changed review, ambiguous thread or missing record keeps
the finding open. Human review requirements and unrelated threads remain in
force. ReviewSensei keeps the original GitHub thread unresolved. If the target
branch requires conversation resolution, that thread can still block merging
even after the new commit earns its own successful check and approval.

If the previous writer is still in reconciliation after its credential was
revoked, a verified maintainer full rescan may reserve one read-only analysis
for the exact current head. The coordinator rereads the unedited source comment
and verifies the actor's permission. This analysis uses the full current diff,
not saved finding classifications or the earlier incremental baseline. Look
for its findings in the Actions summary, not a new PR review. Existing findings
and publication receipts remain intact. The reservation never issues a writer
token, clears a hold, resolves a thread, or approves a PR. The coordinator
deduplicates a rescan by head and source comment. Posting another comment
can consume more calls. Reconcile the original run before any further action.

### Review service setup rejected

If review service construction rejects its inputs before dispatch, look for
`v6_service_setup_rejected` and `review_service_configuration` in the durable
hold. Construction starts no model calls. Preserve any earlier accounting,
the owner record and the check receipt. The check still requires action.

Correcting configuration does not settle a writer or authorize a retry.
The proposed [ADR 0163](adr/0163-interrupted-inventory-recovery.md) also
covers this exact rejection before a review plan exists. Only an independently
authorized review on a different head can proceed after both the original
check and the cleared writer have been verified. The coordinator must accept
the original receipt, grant a new lease and pass the second evidence check.
An older check without a matching durable hold remains unresolved. Never
infer a missing record from the check, a zero call count or lease expiry.
Pre-plan hold recovery also requires authenticated `WriteIntentRecord` and
`CompletionReceiptRecord` readback for any prior command reply (effect ID,
App/bot author, parent thread, and body commitment); historical unreceipted
`<!-- reviewsensei:command-reply op=... -->` acks stay held by design.

### Interrupted blob fetch before review planning (proposed)

A `v6_diff_inventory_incomplete` hold can coexist with a finished
`action_required` check and no review. Preserve the original workflow,
owner, hold, intent, receipt and check. A summary-only analysis does not
satisfy the native approval requirement.

[ADR 0163](adr/0163-interrupted-inventory-recovery.md) describes an unreleased path
for a proved `RemoteDisconnected` failure before planning. It requires
a cleared writer, the complete App history and a matching readback of
the original check. Only an independently authorized review of a different
head can use this path. A same-head rerun, a rescan and a remaining-work
request cannot recover this hold. Do not manufacture a new revision to
trigger it.

After a successful handoff, a later review can store its final result in
parts. The runner verifies the manifest against that review's own plan and
requires receipts for both the review and its check. Partial findings and
charges stay in force. If the job reports `inventory_hold_witness`, retain
the original records and inspect the plan, part comments, manifest, write
receipts and coordinator status. A missing witness grants no retry.

If the coordinator cannot confirm the original operation, the evidence
changes, a successor already has an analysis claim or a response is lost,
stop and preserve the evidence. An idle slot does not prove the handoff.
Treat the old hold and any read-only work as separate historical records.
A subsequent review must establish its own coverage, approval and CI.

### Legacy Decision receipts and partial reviews

A legacy Decision receipt can remain partial after every published finding is
disposed. Dispositions clear only the identified findings and compatible
threads; they do not prove why the original review was partial. In particular,
the old 1.0 and 1.1 Decision receipts do not distinguish complete primary analysis
from other hold causes. Seeing every planned hunk in progress receipts does
not on its own prove that the latest authenticated result has no other unknowns.

New pinned reviews may record Decision receipt 1.2 with the exact head, the
original primary-completeness observation, and `partial_reasons`. Assessed
human questions are distinct from unassessed candidates, unavailable or
unsettled verification, changed candidate inventories, and unexplained partial
status. A maintainer's disposition does not change the saved receipt or its
reasons. When a deferred provider call changes the candidate assessments, the
new receipt derives reasons from those updated rows and preserves the original
same-head observations. A mix of older and newer batch receipts cannot prove
1.2 diagnostics for the whole review. These diagnostics are not approval
authority, and missing or incompatible evidence cannot prove completion.
Use a runner that understands the new receipt before relying on its diagnostics.
If the optional fields would exceed the receipt or result byte limit, the
runner keeps the exact 1.0 or 1.1 assessment when possible, including after
applying or merging deferred decisions. Dropping optional fields does not change
the verdict or the saved call charges. An older receipt and one saved without
room for diagnostics have the same shape. Neither can establish why a partial
review stopped.

A newly evaluated same-repository legacy review can settle a human-only hold
after the authenticated publication and original primary plan establish every
reviewed hunk and exact candidate instance. Each remaining human question must
have an explicit, durably recorded exact-head disposition on its own instance.
A shared lifecycle fingerprint and a deferred finding do not stand in for that
proof. Missing, unavailable, stale, changed, or unassessed results still hold.
If exact candidate digests do not fit, the runner retains the diagnostic
reasons when possible. Reasons alone cannot settle a human-only hold.
The approval projection does not rewrite the saved partial review or its
Decision evidence and does not bypass normal required findings or thread gates.
Legacy results created by older runners do not contain this proof. After a
compatible runner is active, a fresh review is needed to produce it.

## Record legitimate maintainer decisions in batches

Assess every finding against its source and evidence before accepting its risk.
The command below records a human disposition, not an independently verified fix.
It requires the existing maintainer/admin authority and current finding identity.
Up to **10 finding IDs per comment** keeps authorization, storage writes and
readback bounded. Spaces or commas separate IDs. Post another assessed batch
when more findings remain; the limit applies to each request, not a total of ten
findings in the review.

```text
@reviewsensei override RS-ABC123 RS-DEF456 acceptable risk
@reviewsensei accept-risk abc123abc123abcd --reason tracked mitigation
@reviewsensei verify
```

In the v6 source candidate, each finding ID binds its path, line, side and complete explanation
on the reviewed head. The review body shows the ID beside the finding. Review
status also lists the IDs of open findings from saved reviews. Exact duplicates
share a target. A historical lifecycle fingerprint can identify one instance
when its mapping is unique. If several instances share it, the command reports
their IDs and records no decisions from that request. Saved ambiguous decisions
remain in the ledger and leave the findings open.

An override accepts risk on the reviewed commit only. After a push, a required
finding published in the review body without an inline thread still needs a
verified fix or a new decision on the current commit.

For an older inline thread on the current head with only a lifecycle marker,
ReviewSensei matches the original path, line, side and full explanation to the
saved finding. A thread that requires human clearance stays open when that
match is missing or its instance marker is unreadable.

The compatible snapshot writer preserves all audit fields in authenticated,
immutable parts and commits one complete inventory reference in the session.
It does not remove the ten-ID command limit, increase the request budget, or
drop earlier decisions. A fresh process validates the complete referenced
inventory. Missing or corrupt parts withhold approval; there is no inline or
empty-inventory fallback. Small legacy records remain readable.

Storage is finite: at most 4,096 snapshot entries, 32 parts per snapshot,
2 MiB decoded evidence, and the existing 256-part / 8 MiB retained-part limit.
The default reviewer inventory has its own smaller admission limits. Replacing
snapshots retains prior immutable parts, so storage capacity can be exhausted
before the entry ceiling. A capacity diagnostic requires evidence-preserving
operator repair; do not split requests indefinitely, remove audit fields,
rotate actors, or change the head just to evade it.

## Finish thread cleanup and approval

After recording decisions, use `review status` to inspect the saved state.
Use `verify` to recheck approval if fresh analysis is acceptable when no complete
current review can be reused. If it reports unconfirmed thread
resolution or a retained decision with failed gate re-evaluation, first check
whether the operation committed. On the unchanged source/head, a fresh supported
`verify` request resumes unresolved work under a new request's own allowance.
Already resolved matching threads are observations; reopened threads must be
reconciled again. Every actual mutation and final approval retains current
identity, finding, permission and eligibility checks. Cleanup of an authenticated complete review needs no new
inference.

### A later approval after a red Actions run

The original `review / v6` job reports what that attempt achieved. For
example, it can fail after publishing a partial review with unresolved findings.
A later maintainer disposition can make the App check pass and let the App
approve the same commit; it does not change the earlier job result.

In this repository, the **ReviewSensei App approval** workflow listens for the
App's submitted approval. It goes green only after reading back the current
App verdict for that PR and a successful App check for the exact current head
commit. It fails closed if the App check cannot be uniquely identified. It does
not rerun inference, change branch protection, or grant
approval.

In `malsabbagh/review-sensei`, the **ReviewSensei approval-only retry**
workflow runs on trusted `main` even when the PR targets a stacked or release
branch in the same repository. It requests one retry of the original
`review / v6` job after the listener succeeds. The job must have passed
the versioned routing step and failed only at review. The PR number, head
commit, base branch name and base commit must still match. Retargeting a PR
invalidates the old match even if the two branches point to the same commit.

Only one review run may qualify. Completed runs for an earlier base and
confirmed skipped callers with no executed steps do not compete with it.
An active run, ambiguous history or fork blocks the request. For bases other
than `main`, the verifier pinned by the original signed v6 tag must also
match the trusted verifier byte for byte. Older main-only jobs cannot gain
this support through a job retry. Attempt one stays visible.

On the Actions bot retry, the pinned verifier checks the App approval and
check again. A mismatch or read error fails the retry without running a
review. A match completes the job without inference, publishing, or artifact
uploads. A maintainer's manual rerun is still normal recovery and can invoke
providers. Use the App-owned **ReviewSensei** check and normal CI for ongoing
merge enforcement: neither Actions result tracks later dismissals or commits.
See [ADR 0151](adr/0151-approval-only-review-retry.md) for rollout and rollback.

#### Downstream callers: an approval is not a rerun

Once the signed channel includes the updated hosted `v6-run` command,
its job summary directs maintainers to the read-only inspector after both
workflows finish. The command makes zero recovery requests after publication.
It cannot certify its own final job result or spend an unknown remainder of
the caller's GitHub request budget. The inspector identifies a candidate
retry on the original `pull_request` run. Do not replay the approving command.
This requires no new workflow, service or permission. A missing PR base
holds before review.

- Before choosing a retry, run the read-only inspector below. It must find
  one matching PR run. The complete listing counts every run on the commit.
  A run bound to a single different PR is excluded after validation.
  Missing or multiple PR associations and duplicate run IDs stop recovery.
  The inspector can disregard a skipped draft caller only when
  GitHub confirms one skipped `review` job on attempt one with zero steps,
  on the same repository, PR, head and base. This proof is required whether
  the workflow reports `skipped` or `success`. The retry checks that history
  again. Any competing execution or incomplete listing stops approval
  recovery. An ordinary human retry of a different failure checks its own
  selected run first. The verifier authenticates the caller on both revisions
  and the signed workflow used by the first attempt before it trusts even a
  successful or skipped review step.
- If cancellation or timeout interrupted the first attempt, an authenticated
  human may restart ordinary review when the complete job list is empty
  or contains only a finished `review / plan` job. If present, its conclusion must be `success`,
  `cancelled` or `timed_out`. The caller and signed workflow must match
  and the plan must contain no review step. This retry can use inference.
  It grants no approval and is unavailable to the inspector and bot.
- If the review step is absent after a setup failure, a verified human can
  restart ordinary review only when the signed workflow is unchanged and
  its completed jobs show a successful plan and one failed setup step in
  the declared order. The job lookup must agree with the attempt listing,
  including both timestamps and the steps. A missing step alone proves
  nothing. This path can use inference and cannot grant approval.
- A successful review step can already have published a verdict, even
  when diagnostics later fail or the run is cancelled. A human retry
  requires the original numbered step log to prove a policy skip or
  analysis without a write and zero calls, bound to that run and those
  revisions. A published verdict or missing proof stops this retry.
- For a failed review step, the same ordinary retry rule applies to both
  log sources. The first attempt must show a separate diagnostic bound to
  this run, an idle coordinator, a released lease and zero calls in the
  attempt and operation. A publication, receipt, missing evidence or
  unknown call count stops this path. Provider holds and deferred verdicts
  have their own recovery rules below.
- When the first attempt's archive or expanded review step exceeds 16 MiB, only an authenticated
  human retry can use the selected job's streamed log. Its sole failed
  review step must have a time window disjoint from every other executed
  step.
  This can only start an ordinary review, which may use inference. It
  cannot authorize approval-only success. The inspector and bot still
  require the numbered archive member.
- For an eligible unverified verdict, use **Re-run failed jobs** on the
  original workflow. The signed CLI must have printed the released, unverified
  verdict and its repository, PR, head, base and run ID in its final diagnostic.
  Before acquiring a lease, the retried CLI checks that isolated failure and
  the still-current native approval and successful App check. It does not start
  inference or publish another review. Only attempt two can succeed by this route.
- For a provider failure, both the original job and a later successful full
  rescan must have run a signed version supporting provider recovery. The
  rescan is a separate, potentially paid review. A command that succeeds
  only on a later attempt cannot supply the first-attempt rescan receipt.
  A later rerun does not invalidate an earlier successful first attempt.
  The command may queue before the failure, but its review step must
  start afterward and cover the approval. The inspector checks up to 100
  workflow runs created by the approval time at the exact base
  commit. Later runs cannot crowd out a valid rescan. It ignores proven
  skips and reviews whose job or step ran outside the approval time. An
  older step name is harmless only when the job timing rules it out.
  Missing timing, an incomplete listing or an ambiguous match stops
  recovery. An approval or green App check alone cannot qualify
  the retry. Wait for both workflows to finish and run the inspector.
  A `candidate_method` of `rerun-failed-job` identifies the original failed
  job. Check the trusted retry budget before choosing **Re-run failed jobs**.
  Attempt two verifies both
  published reviews, the original App check and the settled rescan receipt
  before acquiring a lease. It reports the original job and rescan run with
  zero inference and publication writes.
- A provider failure whose original runner lacks
  `consumer_provider_retry_version` stays red. Do not rerun it to clear CI.
  Preserve the historical attempt and consult the current App verdict and
  required checks. Moving a tag cannot retrofit a job-specific retry.
- For the older **unverified-verdict** format only, a failed job uses its
  **old** reusable workflow on a job-specific
  retry. For the supported, signed historical runner only, the read-only
  preflight can instead identify `rerun-all-after-channel-update`. Check
  the trusted retry budget and choose **Re-run all jobs** only after the moving
  channel points to this verifier. This starts a new attempt of the same
  workflow run; it does not erase attempt one. GitHub documents the
  [difference between retrying a job and rerunning the workflow](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#behavior-of-reusable-workflows-when-re-running-jobs).
  If the exact historical diagnostic is expired, unsupported or ambiguous,
  don't rerun to clear the job. A failed proof never falls through to a model.
- Check an open PR from a trusted checkout with read access already supplied
  through `GITHUB_TOKEN` or `GH_TOKEN`. Run
  `python3 -I scripts/ci/retry_approved_review.py inspect-consumer OWNER/REPO REPOSITORY_ID PR_NUMBER FULL_HEAD_SHA`.
  This reads canonical workflow bytes as data, executes no PR files and makes
  no writes. It reads the original first-attempt archive and, for provider
  recovery, up to four overlapping command archives in memory, one at a time.
  Only GitHub's numbered review step can supply the original failure or a
  rescan receipt. The failure and its exit marker must be in the same step.
  With step debugging, a successful step may end with the runner's exact
  `##[debug]Finishing: Run ReviewSensei v6 review` line immediately after
  the receipt. Additional output after the receipt is otherwise rejected.
  A record in an adjacent step never qualifies, even in the same second. The
  compressed archive and the expanded step each have a 16 MiB limit.
  Each log download has a 30-second deadline that includes reading the
  pipe and waiting for the downloader to exit. A timeout stops recovery.
  Installed retries use the existing workflow token only on the GitHub
  API request. The downloader accepts one HTTPS redirect to Actions log
  storage, sends no API credentials there and stops on any further redirect
  or failed response. Each installed metadata lookup makes one request
  and rejects all redirects. The downloader streams metadata and stops
  at 16 MiB per response. Both the installed retry and the local inspector
  bound the pipe before JSON decoding and require a successful child exit.
  A local inspector uses the same downloader. With only a CLI keyring
  login it stops before making requests, since the CLI can follow extra
  redirects outside the request allowance.
  One counter covers all recovery reads. It charges each metadata query
  and reserves two requests for each log endpoint and its redirect,
  including the optional whole-job log. The standalone inspector has a
  ceiling of 512. A matching history returns `mode: conditional`,
  `condition: trusted-retry-budget-unverified` and a `candidate_method`.
  The inspector cannot read the installed retry's trusted allowance.
  Its `inspection_requests` counts the inspection only. Attempt two makes
  different reads and must recheck the live history. The installed verifier
  uses the smaller of 512 and the trusted `api_request_limit` minus six
  requests reserved for initial and final PR reads. If the allowance is
  unknown or insufficient, hold the retry. An authenticated human retry that continues
  to ordinary review shares the remaining allowance across event checks,
  workflow reads, App operations and coordinator exchanges. Each exchange
  reserves one OIDC request and one Worker request before either starts.
  Acquisition also reserves a single lease release. A fresh search never
  resets the allowance.
  Exhaustion stops verification before another request or a model call.
  Discovery filters by command event and accepts at most 100 runs across
  issue comments and manual dispatches combined. Only the first attempt
  can supply a publication receipt. Later attempts must each have enough
  timing evidence to rule out a competing review step during approval.
  An overlapping cleanup step alone does not block recovery.
  After the archive reads,
  the verifier repeats both filtered listings at each closing check.
  A changed run, attempt, interval or outcome stops recovery. Each workflow search
  has a 60-second deadline including nested attempt and job reads.
  Discovery checks the original job by ID before downloading command logs.
  Three live review searches, up to four rereads of the last page and one
  check for new submissions share a limit of 20 pages of at most 100 reviews.
  All review searches and closing reads by ID share 60 seconds of API time.
  Up to four command receipts can each supply a review and an approval.
  The verifier checks every review ID used to order those receipts.
  A rescan effect must have a valid publication marker on the first read.
  Its comparison includes a digest of the marker, so changing the operation
  or payload under the same review ID stops recovery.
  It rechecks those IDs after looking up the selected approval, including
  earlier approvals and tied change requests on previous pages. The retry
  must still have the same attempt number and triggering actor. After the
  first pass over the App reviews on this commit, the verifier checks the
  live retry identity, workflow inventory, PR and App check. It confirms
  the same reviews in reverse order, including ordinary comments that could
  gain a publication marker. Both passes share the original limits. They
  bracket the live checks and detect changes across that interval.
  After the reverse pass it rechecks the live retry identity, PR/command
  workflow inventory, PR binding, and bounded unique App check listing
  requiring the same check ID, since a competing run can appear, a check
  conclusion can change, or a second check can appear without a new review.
  It then re-reads the selected
  approval by ID to detect an in-place dismissal while the check request was
  in flight, and checks that
  the first position beyond the observed review history is still empty.
  These bounded observations cannot lock GitHub against a later change.
  A full final page requires another read to confirm the end of history.
  Exhausted limits, overlapping pages or a missing verdict stop recovery.
  Downstream recovery only accepts PRs targeting the repository's default
  branch. A run on the same head for a different PR may target a stack
  branch. The verifier excludes it only after authenticating the repository,
  workflow, head and single distinct PR association. The selected PR must
  retain its original base. The rescan workflow must run on that commit. A separate
  signed record can exclude a completed publication for another PR or
  a different commit of the same PR. The check and review IDs must be
  distinct from the current approval. Only a different PR, such as a
  stacked PR targeting its parent branch, can supply its own base for
  exclusion. Two commands on the same revision may share the App check.
  Excluding an earlier command requires its own signed receipt, a distinct
  live comment or change request within its review step, and an earlier
  generation and lease epoch. If it also approved, its distinct native
  approval must still be visible within that step, after or at the time of
  its comment and no later than the next publication. Its approval cannot
  stand in for the selected rescan.
  For a settled blocking verdict (`published_review_verdict=1`), the
  verifier in `v6_post_delivery.py` requires a failed check and a matching
  native change request. The [Decision in ADR 0057](adr/0057-one-check-run-as-the-single-merge-authority.md#decision)
  explicitly selects `REQUEST_CHANGES` for `auto-approve` with required fixes.
  The [App review policy](github-app-auth.md)
  distinguishes auto-approval from comment-only policies. A check can
  block a merge on its own. A comment paired with a failed check can
  leave the runner on hold without a verified verdict, even with a
  receipt for the comment itself. That receipt confirms delivery only.
  It cannot prove that this earlier command settled.
  A pre-publication policy skip or a read-only analysis can also rule
  out a command. A pause or uncertain write cannot.
  The matching rescan still needs the exact PR head, original base,
  failed run and job. An in-progress command can be excluded only when
  its authenticated first attempt started strictly after approval.
  The selected rescan must start strictly after the failed review step.
  Cleanup may still be running. A command that started earlier can still
  publish during the approval window. Its signed evidence must rule it
  out before another command can qualify.
  A failed, cancelled or timed-out command may already have published.
  Its job and review intervals must exclude it from the approval window.
  A completed attempt with an empty job list or a single skipped caller
  with no steps never started a reusable workflow. For any other attempt
  that overlaps approval, the verifier authenticates the caller and its
  recorded signed tag before using job names or times. It requires one
  planning job and at most one review job. Before excluding an overlapping
  job by its review step's timing or skipped state, the verifier checks
  the entire step list against the declared order. It recognizes GitHub's
  setup, completion and matching post-action steps. Unknown jobs or
  additional steps stop recovery.
  For an enrolled provider failure, approval may arrive while the
  original job uploads diagnostics. The signed terminal output records
  `consumer_rescan_intent` with the rescan's own scope, full-review flag,
  check and approval IDs. It cannot certify the original failure or
  authorize a retry. Both the inspector and retry bind the original run
  and job independently after completion. They compare the attempt's
  unique failed review job against GitHub's job record by ID and verify
  its isolated review failure and the successful rescan receipt. An
  ordinary command scope alone cannot supply that proof. A deferred
  verdict still requires approval after the whole job. Each live App
  check must have the same positive integer ID.
  After reading the archives, the inspector and retry each make two
  bounded checks of workflow history followed by full review history. Each must
  confirm the original run is unique and the same approval remains
  current. An older approval can remain visible after a newer verdict.
  After pagination, the verifier compares workflow listings with the
  authenticated inventory, including run IDs, PR bindings and attempt
  states. When command receipts establish publication order, the
  verifier checks the workflow, PR and App check between two reads of
  the relevant review IDs. It checks for new submissions last. Review
  IDs, states, commits, times, authors and publication markers must match.
  The signed command records a digest of the expected marker from its
  confirmed delivery receipt. Each command used to order a publication
  on this revision must match that digest on the first read and throughout
  verification. A missing digest or a substituted marker stops recovery.
  A new verdict can leave the old approval in place. A dismissal of that
  approval or an earlier change request can leave the last page unchanged,
  so the verifier also checks those reviews by ID. The selected approval
  gets a direct read after the closing App check on every page, even
  without a command witness. These
  separate API reads cannot lock GitHub against later changes. The retry
  independently verifies the evidence. Live approval and CI still apply.
  A later App review with a v6 publication marker blocks recovery even
  if the check stayed green.
  Ordinary discussion does not count as a published verdict. A marked
  review in the same second as the approval requires a matching publication
  receipt or a verified earlier generation. A change request in that
  second needs its own exact review ID in a distinct, settled receipt
  on the same check with an earlier generation and lease epoch. A tied
  dismissal always stops recovery. Two native approvals tied for the
  latest timestamp also stop recovery. Review IDs cannot order them.
  For a deferred verdict, the
  signed approving command can account for its own comment only when its
  successful step binds both live review IDs, the original slot and check,
  and a newer generation and lease epoch. An unaccounted comment blocks
  recovery. An inline disposition can approve an existing review. Its
  thread reply does not create a marked PR review and cannot account
  for a simultaneous publication. A provider failure still requires
  the full rescan binding.
  The same App check must pass before and after each full review search
  and at the closing PR read. The inspector also checks that the selected
  live run still reports a failed first attempt. An incomplete job list
  blocks recovery.
  Each terminal diagnostic must fit in 16 KiB. Too many candidates or
  missing, oversized or ambiguous records stop recovery.
  No log content is saved, printed or sent to a provider.
- Fork PRs, changed caller bytes, a stale head or base, unrelated failures,
  and ambiguous runs, reviews or checks are ineligible. Keep normal CI and
  the native App check required. A successful historical attempt is not an
  approval for a subsequently changed or dismissed review.

The canonical caller and the registered App currently grant **Actions: read**,
not the **Actions: write** required by GitHub's job-rerun API. No automatic
downstream job restart is enabled by this feature. Do not add tokens to the
consumer PR workflow. See the [authority boundary](adr/0151-approval-only-review-retry.md).

### Replaying a v6 native check (unreleased source change)

A completed review and its GitHub check are separate effects. The first check
for a repository, PR number and head reserves its creation on the PR and records
the native ID after confirmation. Another delivery of the same result reuses
that ID without creating a check, posting comments, publishing another review
or approving again. A legitimate change to the verdict updates that same ID;
the check alone cannot authorize approval.

If GitHub accepted the create but the response was lost, the workflow reads all
pages for the expected App and head and verifies the PR-specific marker before
recording a receipt. If it cannot prove which native run belongs to the intent,
it does **not** submit a second create or approve. Restore read access or wait
for the missing native result to become visible, then run `@reviewsensei verify`.
Two competing native IDs or a pre-upgrade check without a PR-bound marker are
not guessed from their names: investigate the ambiguity or review a new head.
No check is deleted or neutralized to get a passing result.

### Separate cleanup capability (unreleased candidate)

Hosted 0.3.15 stops a cleanup batch after a permission denial. It does not include
the new `thread_resolve` capability described in [ADR 0110](adr/archive/0110-repository-bound-thread-cleanup.md).
The candidate adds a separate App token for `verify` and disposition
re-finalization, requesting Contents: write and Pull requests: write for the
authenticated requesting repository and installation. Ordinary review and check
tokens retain their existing scopes. There is no repository-specific exception,
PAT fallback or automatic settings change. Contents: write can write repository
content; it is not a GitHub thread-only permission.

Use this recovery only after the qualified broker and hosted versions are
deployed, installation grants are verified and applicable rollout/issuance
approval is recorded. A previous `FORBIDDEN` is not permission to retry unchanged.
After an authorization repair and reconciliation of any uncertain operation,
an authorized operator can issue one supported current-head command:

```text
@reviewsensei verify
```

Discovery and authority checks precede lazy issuance. The original request
allowance remains bounded; command finalization acquires its separate check
token after cleanup. Cleanup holds one whole check-capability exchange, the
check publication write pair and the final approval reads, so durable thread
progress cannot spend the room those following phases need in one request. If
another phase remains unfunded, its diagnostic records that closed stage; an
unfunded check defers a new approval while preserving any already-observed
native approval. Inspect actual progress and its next action before a new
request. No progress, another denial, changed head or missing authority needs
diagnosis rather than an unchanged command loop. Review supersession and reply
publication do not implicitly request the new token. Verify final thread state,
the actual native `APPROVED` review and exact-head check independently.

If a bounded retry makes no progress, retain its diagnostic and inspect the
specific unresolved conversations and authority checks before another retry.
An authorized maintainer may use GitHub's normal **Resolve conversation** control
after independently assessing that conversation. This records a native thread
resolution; it does not record a finding-risk decision or supply missing analysis
or human evidence. Run supported finalization afterward and verify its actual
outcome. Manual resolution does not establish that automatic cleanup is fixed.

A lost response is an uncertain outcome, not proof the write failed. Reconcile
retained decisions, the original native review and the current check before
retrying. The existing approval marker binds the exact result/head; sequential
replay must reuse that approval rather than post another one. Serialize commands
for one PR; GitHub comment updates do not provide a distributed CAS lock.

For a new head or changed policy/base/source, re-establish the current review
and finding authority. Old decisions and receipts cannot grant approval to a
stale or different review. Missing coverage, an unresolved human decision,
revoked authority, invalid evidence or required qualification still withholds
approval. An explicit coverage-risk decision is a separate elevated policy path,
not implied by finding overrides.

## Verify the actual outcome

Completion means an App-authored native **APPROVED** review for the intended
head/result, the current ReviewSensei check is successful, and required native
threads are confirmed resolved. Record those IDs and the installed versions.
A green workflow, a comment saying decisions were stored, or a merged PR alone
is not that receipt.

### Operational failure observation (hosted 0.3.14+)

Candidate hosted sources also emit `review-sensei: finalization` observations
around the accounting close. `not_entered` means its publication/cleanup gate
refused entry (or `terminal_entry_failed` identifies failed terminal setup);
`entered` has unknown dispatch counts. A subsequent `returned`
or `raised` observation reports mutation dispatches observed during that close
interval and how many remain uncertain. They are not necessarily terminal
PATCHes, and a response does not prove its effect. An entry without a closing
observation cannot establish non-dispatch. These bounded log observations add
no HTTP work, retain no exception text, and confer no recovery authority.
They do not repair historical runs whose finalization evidence is absent.
The module exposes `CLOSE_NOT_ENTERED_REASONS` as its reason vocabulary;
unexpected values emit the fixed `unrecognized_reason` marker rather than raw
input or an anonymous null reason. This marker conveys no recovery authority.

The separate `approval-operation-failure` schema 1.0 observation was introduced
in hosted 0.3.14 for `verify` and finding-disposition re-finalization. It is not
available in hosted 0.3.13. When one of those operations observes a failure, the
line identifies the first failure in each phase of eligibility readback, check
publication, thread cleanup and approval, plus bounded failure counts. It reports closed stage/reason names and allowlisted
HTTP/GraphQL categories; raw messages, responses, tokens and source are excluded.
Later call exhaustion does not replace an earlier failure in another phase.

The original budget's observed calls and 64-call ceiling are separate from its
60-call ordinary-dispatch limit: four calls remain reserved for explicit final
work. No counter or deadline is refreshed. Transport request attempts include
invocations rejected locally by an inner allowance; they are not network-call
counts. `approval_request_attempted` means the finalizer invoked the approval
HTTP adapter, not that the POST reached GitHub. `network_dispatch_observed` is
null because this observation cannot establish that boundary. A failure before
that adapter invocation records false; a lost dispatched response remains
uncertain until the native review is read back.

The observation adds no requests and never controls eligibility. Inspect its
first failing stage before another unchanged retry. A REST check can succeed
before a later GraphQL read or approval request fails. Preserve both facts; do
not expand permissions, reset resource budgets, repeat inference, or claim
native approval from that check. The original `approval-progress` 1.0 document
is unchanged and remains the final machine-readable line.

A cleanup `FORBIDDEN`, `UNAUTHORIZED`, HTTP 401 or HTTP 403 is an authorization
hold. Retain recorded decisions and confirmed thread state. Do not follow a
generic `retry_verify` suggestion until the denial has been investigated and
materially relevant authority evidence or a reviewed supported recovery path
allows it. Do not switch actors, substitute a broader token or change App,
installation or workflow permissions as a retry. Any needed access expansion
requires an explicit scoped approval. An uncertain lost response is different:
read back the original target before deciding whether any write remains needed.

When blocked, retain the source event, exact head, installed versions, reason,
recorded/unrecorded decision counts, thread state and next supported command.
Do not include tokens, raw provider output or private source in diagnostics.

## Read finalization progress

The compatible command diagnostics can emit an `approval-progress` JSON line
with schema version 1.0. Its head, result digest and source review ID identify
the observation. `honored_findings` counts authenticated current index entries,
not IDs merely requested in a comment. Unknown coverage counts, human counts
and original media source IDs are null. Recorded qualification describes the
retained fact; it does not claim this command freshly qualified a provider.

`decided_thread_reconciliation` concerns decided findings, not every native
thread. `requested_check_conclusion` is distinct from confirmed check publication.
A missing check token is `not-attempted`; a failed or permission-denied request
is `unconfirmed`. Only a successful create/update with an observed positive
check ID is confirmed. An unreadable approval response is `not-observed`, since
the write may have committed; it is not evidence that approval was withheld.
Approval can be submitted even when a later check update fails, so preserve
`approval_state` and reconcile that review before retrying. The observation adds
no request, authority or budget and never feeds eligibility.

For `next_action: inspect_partial_source`, inspect the referenced retained
review. A verify command has not established reusable text scope or media
confirmation authority. Choose validated remaining-text work, a fresh full rescan
for confirmed prior-finding uncertainty, or the original media source replay as
appropriate; do not repeat the same operation
without checking its actual outcome. Missing evidence requires repair, not
clearing a flag or relabeling partial analysis complete.

## Explicitly accept an assessed coverage uncertainty

A v6 review can finish all planned batches and still require human assessment
of an oversized text line. The native review and `@reviewsensei review status`
group the old/new diff ranges by file. The preview shows up to ten ranges
across up to ten files and gives a shown/total count for each listed file.
Each listed file gets at least one location. If other files are omitted, the
preview also reports how many unsupported ranges belong to those files.
The saved review inventory lists every unsupported range, including when no
text fit in a batch. A PR with planned batches also records those ranges in its
batch plan. A maintainer can inspect the identified ranges and assess the
coverage risk, or the author can rework the change so a new review can cover it.
A media acknowledgement applies only to media.

The installed caller must route this command to the command handler. An older
caller can send it to discussion even when the activated reusable workflow
supports it. Updating `v5` does not replace the caller's embedded fallback.
Check and review its migration before posting any new command:

```bash
review-sensei-github setup --check
review-sensei-github setup --diff
review-sensei-github setup --migrate --write
review-sensei-github setup --check
```

The current source migration preserves the caller's runner label and its
`hosted_runner` input, checkout pin and custom secrets. Confirm that the installed
CLI includes this migration fix before writing a customized caller.
Unsupported input-key spellings and multiline input mappings require manual
assessment: migration refuses them without modifying the file. Review and
publish the caller change through the repository's normal process; generating a
local migration does not activate it. A previous discussion reply is not an
accepted exception. Reconcile its original operation and accounting before
deciding whether a new current-head command is justified.

A maintainer/admin may make the separately audited coverage-risk decision when
the current supported policy permits it. Assess the exact missing evidence
first and explain the accepted risk. This is a human policy exception, not proof
that AI reviewed the missing work, and it cannot waive independent authority,
source-integrity, required finding, thread or provider-qualification gates.

```text
@reviewsensei accept-coverage-uncertainty --reason Independently assessed remaining coverage risk and tracked mitigation
@reviewsensei verify
```

The decision binds the current head and exact incomplete-evidence inventory.
Inspect the resulting exception outcome and actual native review; a new source,
head or policy needs fresh assessment. Do not use this command to hide a failed
publication, corrupt receipt or unverified security requirement.

## Historical review recovery and nonterminal boundaries

Historical incidents and interrupted workflows must be classified from retained
session, accounting, and native GitHub witnesses before any replay or restart is
selected ([ADR 0133](adr/archive/0133-historical-review-recovery-and-nonterminal-boundaries.md)).
Use the [PR recovery state matrix](pr-recovery-state-matrix.md) to distinguish
in-place recovery from a hold, a separately authorized successor, and an
original attempt that cannot be proved from retained evidence.
Offline classifiers, recovery descriptors, formatter comparisons, and
attempt-evidence packets (`AttemptEvidencePacket`, `NoTransactionAttemptPacket`,
`PendingReassessmentAttemptPacket`, and `PublicationOverflowAttemptPacket`)
always carry `authority=False`: they are read-only evidence bindings, never live
settlement receipts, and they never reset ledgers, reenroll sessions, or rerun
merged pull requests. Note that running `verify` on a live pull request can still
mutate checks, review threads, or native approval even without model inference,
so historical incidents remain unsettled in live history until authenticated
native receipts are recorded:

- **Historical recovery matrix and attempt-evidence packets (`recovery_route_advisor`, `historical_completion`, G03):**
  Every session record and completion witness resolves to a closed state code,
  an immutable `AttemptEvidencePacket` (`authority=False`), and a bounded route
  (`ordinary_rollover`, `automatic_historical_completion`,
  `same_run_attempt2_retained_replay`, `pre_entry_abort_rollover`,
  `pending_reassessment_continuation`, `targeted_human_disposition`,
  `quarantine_published_tail_isolation`, `quarantine_prepublication_isolation`,
  or `controlled_serialized_restart`). Valid terminal command actions whose
  `terminal_transaction` review marker is null remain terminal
  (`state_code="terminal_action_without_review_transaction"`,
  `terminal_settlement_form="authenticated_terminal_action_null_review_marker"`,
  or `state_code="terminal_action_settled"`,
  `terminal_settlement_form="authenticated_terminal_action_with_prior_review_marker"`),
  so a null review terminal marker alone is never treated as a universal failure
  rule. Terminal action settlement additionally requires positive result
  authentication from the retained-result verifier; missing producer/result proof
  is held with `authenticated_terminal_action_result`, not assumed valid. The
  explicit authentication input is reserved for trusted verification results, not
  an operator assertion. Conversely, ReviewSensei `#443` run `43074015855` generation `11`
  (`transaction.phase == "publication_succeeded"` with null `terminal_transaction`,
  null `terminal_action`, null `analysis_abort` cleanup, and missing close
  diagnostics) is held as `state_code="same_head_unclosed_publication_succeeded"`
  (or across head advance when ineligible, one of the narrow unclosed
  publication states such as `"unclosed_publication_failed_executor"`,
  `"unclosed_publication_unrecognized_executor"`,
  `"unclosed_publication_owner_active"`, or
  `"unclosed_publication_missing_historical_evidence"`)
  with `terminal_settlement_form="unsettled"`, `inferred_cause="unknown"`, and
  explicit missing proofs rather than inventing a diagnosis from absent logs.
- **Pre-entry abort vs provider-entered holds (`pre_entry_abort_recovery`, G29):**
  Generated and supplied review diffs are validated before durable caller
  enrollment using the configured review mode. Unified/orchestrated input uses
  the existing 8 MiB aggregate input ceiling; ordinary input retains the 1 MiB
  ceiling. This changes neither per-request limits nor provider/caller funding.
  Rejecting new input before enrollment does not settle an older retained ledger.
  `NoTransactionAttemptPacket` binds original entry, reservation, caller
  dispatch, owner cessation, executor provenance, and abort/cleanup evidence for
  `SiteVault #142` and `SiteVault #153` shapes without resetting or reenrolling
  sessions. A `phase=no-transaction` abort qualifies as `qualified_pre_entry_abort`
  (`pre_entry_abort_rollover`) only when an authenticated `analysis_abort`
  receipt, ceased owner, confirmed reservation release, clean caller dispatch
  (`uncertain == 0`), zero provider entry, and absence of late native effects
  are proven. Owner cessation requires a recognized terminal run conclusion and
  a complete, nonempty attempt-job listing with distinct positive job IDs and
  recognized terminal conclusions. An unreadable row, conflicting attribution,
  or incomplete native inventory makes absence unproven
  (`complete_late_native_effects_readback`); it does not certify that an effect
  happened. An attributable effect fails `zero_late_native_effects` instead.
  Omitting the offline cessation or negative-effect witness cannot qualify the
  inspector; its result is not ordinary admission authority. The ordinary
  caller independently checks the review and inline inventories before any
  archive or activation write, using the original startup allowance and
  preserving the protected write and readback tail. A same-head row from an
  older terminal operation is excluded only if its exact retained native
  identity and body commitment authenticate it, not because it appears older.
  A stored abort or cleanup root does not settle an opaque original request
  whose exact effect correlation did not survive the process. Keep that
  dispatch charged and held across restart.
  Any run that entered provider execution, held a live reservation,
  left an uncertain request, or lacks an abort receipt stays held under
  `no_transaction_provider_entered`, `no_transaction_active_reservation`,
  `no_transaction_unknown_dispatch`, or `no_transaction_unconfirmed_predecessor`,
  retaining its full non-startup caller liability upper bound into
  `controlled-restart-registry-v1`.
- **Zero-decision human reassessment vs failed finalizer (G30):**
  Historical merged pull requests such as ReviewSensei `#408` stay strictly
  offline (zero live reruns and zero repeated inference). A maintainer explanation
  with zero cleared findings persists durable `pending_reply_pages` receipts bound
  to the exact comment ID, actor, body digest, and head SHA. Recovery distinguishes
  unfinished zero-decision assessment from a failed finalizer after reassessment
  (including after `override`/`accept-risk` pending-set reductions, where unmerged
  same-head continuation can resume finalization with zero new funding and zero
  repeated inference). Duplicate receipt replay, changed head/base, and repeated
  zero-delta explanations reaching `NO_PROGRESS_ZERO_DECISION_LIMIT` fail closed.
- **Nonterminal publication overflow and response-loss controls (G31):**
  Prepublication body-limit overflows keep the retained `ReviewResult` and
  `ReviewConvergencePolicy` digests immutable, preserve the `65,536`-byte
  review-body ceiling, `512`-call caller allowance, `64`/`60` evidence-read
  ceilings, and `32`-part result ceiling without enlargement, and never auto-enroll
  non-`c7` executors into `body-limit-prepublication-v1`. Confirmed
  failure-before-write remains strictly separated from unceased-owner holds
  (`predecessor_owner_active_hold`) and lost-response states
  (`response_loss_unobserved_remote_hold` and
  `response_loss_echo_observed_reconcilable`), which route to
  `reconcile_observed_exact_review` or `reconcile_observed_review_hold` and
  refuse blind restart whenever an exact App review echo already exists.

### Private-context recovery of caller-accounted runs

Standalone `publish` cannot assume ownership or funding of a retained hosted run.
When private-context recovery finds original caller accounting, it refuses with
`original_caller_accounting_transport_required` (typed `absent_context`). Use the
ordinary hosted `review-run` recovery route with its authenticated original-caller
transport. Do not supply a fresh allowance or change run IDs to bypass the hold.
The standalone route's evidence budget is not that transport. Local unbound CLI
recovery remains supported; standalone metered recovery integration remains open.

## Active-finding reconstruction hold (unreleased source correction)

`durable_finding_inventory_recovery_required` means an opted-in active-window or
drift publication has prior-review context but cannot reconstruct its complete
finding inventory and native-effect holds in this process. A reduced persisted
baseline is not that proof, even when all changed text is reviewed or GitHub
threads were resolved, edited or deleted.

This path stops before native publication/reconciliation writes. An unbound
cold application call also checks selected existing ledger history before
reserving or aborting a session round, even if the result claims full coverage
and omits the baseline. Its handoff preserves the exact retained root instead
of changing its generation through a reserve/abort pair. Bound transaction
replay still uses its existing validation gates. The low-level publisher alone
has no independently selected ledger and cannot infer omitted history.

Preserve the original result, baseline criteria, receipts, budget/accounting and
uncertain writes. Do not retry unchanged, omit the baseline, relabel the result as an
initial full review, or recreate native artifacts to bypass the hold. Full
durable lifecycle retention and ordinary cold-process reconstruction remain
unqualified; this correction does not supply them or establish historical
settlement. Existing supported rescan/verify contracts are separate and do not
implicitly grant missing lifecycle authority.

### A prior published baseline cannot be verified (v6)

On a new commit, `v6_prior_inventory_unverified` means an earlier operation
both declared a partitioned finding list and receipted its native PR review,
but the original PR evidence cannot be reconstructed unambiguously. An open
finding might otherwise disappear and make a later clean result look eligible
for approval. The affected evidence is not an old analysis hold: a prior
staging attempt that never published a review does not block the new commit.

Keep the referenced App-authored PR comments, including their original GitHub
IDs. A pasted copy, an Actions artifact, or a previous clean review is not a
replacement. The new-head reader can start in a clean process without any
local cache. This check does not delete, restore, migrate, or schedule anything.

### Exact Decision-only recovery after a carried thread is disposed

A new, authorized exact-head `review remaining` issue comment can continue an
already published partial Decision pass without repeating completed primary
work. Resolving a carried thread can change the byte size of the prompt. In
this case, the runner remeasures the **original** carried inputs and
requires the **entire** recorded plan to match, including both request sizes.
Actual Decision work uses today's surviving priors; disposed threads are not
reopened.

The number of batches is not an eligibility rule. Every batch in the original
packed plan, including finding-free batches, must have a fully reviewed,
ordered output paired with its dispatch and original charges. If an output was
split, its authenticated parts must be intact. The runner replays the normal
merge and admission rules, including candidate renumbering, and compares the
resulting findings, classifications, Decision receipt, and coverage with the
App-receipted partial review. It requires a per-instance disposition for every
earlier thread that disappeared and no post-batch provider spend. A changed
or truncated candidate inventory, a missing original receipt, or scope outside
this primary-proof route is not evidence that Decision finished.

Missing or changed source evidence, an ambiguous plan, or losing all live
prior lineage leaves
`v6_remaining_requires_retained_coverage`. Only the first Actions attempt of
the authorized issue comment is eligible. The operation is bound to that
comment's ID (`v6:<repo-id>:<pr>:rescan:<comment-id>`); a pull-request event
or an Actions rerun is not a new command and grants no new allowance. Only a
separately authorized remaining-work event gets its existing base allowance,
never the old reserve. Adoption alone does not clear a Decision hold or
authorize approval.

## Provider cost reporting

The V6 publication outcome can include a `provider_usage` summary after an
authenticated PR ledger read. It covers the exact repository, PR and full
head, including prior operations on that head. Use `by_operation` to select
an individual review or rescan. The annotation source digest and ordinal
identify a dispatch, including a retry or a shared Decision packet.

`dispatch_inventory_complete` describes the physical attempt inventory.
`unobserved_dispatch_attempts` counts admitted attempts whose opaque adapter
provided no send or response evidence. They leave the inventory incomplete.
`unknown_response_attempts` includes sends that can have incurred a charge
even though the runner lacks a usable response. Each token counter includes a
known subtotal, the number of measured attempts, and a complete total when
every dispatch supplied the counter. Missing totals are JSON `null`.
An explicit reported zero counts as a measurement. Ollama, for example, can
report separate input and output counts with the total still unknown.

Cached input is a subset of prompt tokens. Uncached input requires both
counts. Chat completion output already includes its reasoning tokens.
Gemini reports candidate and thought counts separately, so its inclusive
output requires both. The summary keeps those provider-reported categories
visible alongside inclusive output. If a provider reports positive reasoning
tokens without saying whether completion includes them, inclusive output and
any estimate based on it stay unknown.

For estimates, give `review-sensei-github v6-run --outcome` an optional local
`--provider-rates` JSON file. This example uses illustrative rates.

```json
{
  "schema": "reviewsensei:provider-rates:v1",
  "version": "example-2026-12",
  "rates": [
    {
      "provider": "example-provider",
      "model": "example-model-2026-12",
      "effective_at_ms": 1796083200000,
      "currency": "USD",
      "uncached_input_per_million": "2.00",
      "cached_input_per_million": "0.50",
      "output_per_million": "8.00"
    }
  ]
}
```

Use the exact observed route and an effective time in Unix milliseconds UTC.
The latest effective rate at dispatch is used for the corresponding route.
Use equal input rates for a route with uniform input pricing. A null cached
rate leaves positive cached usage unpriced. Distinct rates require a reported
cache count unless the reported input is zero. The estimate covers the
specified text-token rates. The summary identifies the rate table by version
and digest and includes the applied effective times.

OpenRouter Chat Completions can supply an account charge in `usage.cost`.
Its actual subtotal and any calculated estimates occupy separate currency
maps. Missing prices leave the corresponding attempts unpriced. See
[OpenRouter usage accounting](https://openrouter.ai/blog/llm-cost-per-customer/)
and [Gemini usage metadata](https://ai.google.dev/api/generate-content#UsageMetadata).
