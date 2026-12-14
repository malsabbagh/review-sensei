# Human assessment and complete selected feedback

## When a v6 reply cannot verify the current findings

A v6 reply reads the saved findings from the pull request before choosing between
reassessment and ordinary conversation. If a newer saved result on the same
commit is missing a part or its manifest, a part does not match the manifest's
digest or GitHub comment ID, or an unreadable App-authored manifest still
identifies that commit, the reply stops before calling a model.
The diagnostic is `v6_reassessment_result_unverified`. This is **missing
evidence**, not “no findings”; posting the same reply again does not replace it.

Recover the complete saved result, or complete a newer review on that commit.
A complete later review supersedes the damaged one; a later discussion reply
does not. [Approval verification and recovery](approval-recovery.md) remain
separate. This check neither approves the PR nor treats earlier discussion
comments as authenticated evidence for the triggering reply.

## Request reassessment on the current PR

A human with OWNER, MEMBER or COLLABORATOR association can post an issue
conversation comment on the PR or an inline thread reply containing a standalone
`@reviewsensei`. ASCII case variants work; the legacy `@sensei` handle remains.
For example:

```text
@reviewsensei This worker is local-only. The current patch calls
reject_remote_requests(data) before transmission. Please reassess the concern
on src/worker.py.
```

The explanation is untrusted reference data. It requests judgment supported by
the current complete patch; it grants no approval authority. The default hosted
route separately reloads the complete triggering comment, admits at most 32,768
UTF-8 bytes, and rejects changed or unauthorized sources. A reply can address
only the findings supported by validated human and current-diff citations.
The full published human inventory and every other approval blocker remain.

Admission counts original UTF-8 bytes without trimming or clipping. A 32,769-byte
source is refused before inference. Admission alone does not guarantee a model
call: JSON escaping, complete current patches and framing still have to fit the
256 KiB reassessment prompt. The 4 KiB model reply-body ceiling, response/token
ceilings, total execution budget and source/head/authorization fences are unchanged.

## Read the pending receipt

Replies start with a host-derived **Still pending** section for the exact reviewed
head. It lists every unresolved ID in the trusted human-assessment inventory,
including its full fingerprint, a short reason and the next evidence step.
Validated unresolved decision rationales are used when available. Resolved IDs
are omitted; a missing inventory is reported rather than inferred from prose.
Provider discussion appears separately and cannot add pending authority, even
when it mentions an old finding from a superseded review.

Coverage and other approval requirements appear separately. Current eligibility
retains review/coverage status and other blocker facts, but does not retain a
complete non-human required-finding ID inventory or individual coverage paths.
The reply says so and points to the full current-head review. An empty human
inventory therefore does not imply approval or complete coverage.

Long inventories use at most sixteen deterministic pages. Each host page has a
12 KiB content bound; the full wire comment remains below the existing 16 KiB
ceiling. Head, source timestamp/body/actor, result, inventory, validated decisions
and rendered reply determine the receipt identity. Each page is read back with
its exact App-authored body. Source, latest eligibility and current base/head are
fenced between pages and before authority activation. A failed or stale delivery
cannot refresh eligibility or finalize approval. Identical retries reconcile the
complete page set; partial retries preserve already confirmed pages.

One additional publication envelope caps physical requests at 128, non-GET/HEAD
requests at 32 (including GraphQL), and elapsed publication time at 60 seconds
across all pages, readbacks and authority fences. Existing feedback/operation
allowances remain in force and are never replenished per page. An exhausted
allowance fails closed. These transport bounds are separate from provider context
and total inference budgets. A retry after durable reassessment can emit one new
empty-pending receipt for the updated state without another provider call;
identical subsequent retries deduplicate that receipt.

`@reviewsensei Please approve`, bare dismissal, unrelated explanation and manual
thread resolution do not clear that inventory. A changed head/base needs a fresh
compatible current review. If a legacy review lacks its complete inventory, run
a new full review; prose and short display IDs cannot reconstruct authority.

## Reassess one pending finding (v6 source candidate)

A contributor with verified repository write access can ask v6 to reassess one
pending human finding. Use a new PR comment or inline reply. Put the command on
the first line, replacing the ID and commit SHA with those of the **current**
review, and put the complete factual explanation on the following lines:

```text
@reviewsensei reassess finding RS-ABC123 commit 0123456789abcdef0123456789abcdef01234567
The new MAX_SIZE comparison rejects oversized input before reading the record.
```

For a cross-file claim, [include the exact additional changed paths](v6-joint-reassessment-evidence.md). Part checks alone cannot clear a finding.

The command accepts a printed `RS-` ID that identifies exactly one current
instance, or that instance's full 64-character fingerprint. It requires the
full head SHA. Unknown, ambiguous, already cleared or stale findings are
refused, as are changed or unauthorized sources. The explanation comes from
the complete authenticated triggering comment, not from clipped discussion.

Only the named finding and its current file evidence go to the model. The reply
reports whether it cleared and how many human findings remain; every other
finding stays pending, and normal approval policy still applies. This is not
`verify`, a maintainer override, a whole-PR rescan, or automatic traversal of
the remaining findings. Activation requires a reviewed v6 package and workflow
cutoff; it is not a claim about older installed versions.

## Continue through many findings without naming a target

On a current v6 review with a verified base and head, an ordinary authorized
`@sensei` reply takes the next turn through the pending human findings. Each
turn admits up to the existing per-request finding allowance, **not** a limit
on the whole PR. If complete evidence for a group cannot fit, the runner tries
a smaller group without starting a model call. An individually unassessable
finding is reported and stays open; it does not hide the findings after it.
The reply says how many were assessed, cleared and still pending.

A distinct authorized reply continues from the last **delivered** turn for
that exact review. Rerunning the same delivery reuses its saved result and
original call count. If a preceding turn has a saved result but no confirmed
delivery receipt, replay that original delivery before starting another turn.
An uncertain dispatch without a saved result still holds.
The PR stores the visited finding IDs and their review, base and remaining
inventory bindings. Visiting is not clearing: only supported, confirmed
dispositions remove findings. A new review starts its own traversal; once a
pass ends, still-open findings can be revisited. Review Sensei does not schedule
new model calls on its own or approve because a window is exhausted.

## Keep the workflows distinct

| Action | Meaning |
| --- | --- |
| Ordinary discussion | Selected chat context: at most twenty messages, up to 1,024 bytes per message. It is not a complete feedback archive. |
| Human reassessment | Complete admitted factual source and complete required current patches, validated against existing pending finding identities. |
| Explicit targeted reassessment | V6 single-finding command on the current commit; scopes dispatch while preserving all other obligations. This does not advance the untargeted turn. |
| Broader discovery | A separate bounded discovery wave under trusted unified/automatic-review/write policy; omission cannot retire an earlier concern. |
| Session disposition | A maintainer decision bound to the session/finding/head; it grants no blanket human-completion or approval authority. |
| Thread resolution | Conversation state; independently maintained human obligations remain until valid reassessment. |
| Approval | A separate exact-head finalizer operation after all applicable review, coverage, qualification, capability and blocker checks. |

There is no general `mark human assessment complete` command. Recognized parser
commands are `review status`, `review pause`, `review continue`, `review reenroll`,
`verify`, `dismiss|defer|accept-risk <16–64 hex ID> --reason <reason>`,
`I reviewed the media files and I approve`, and
`override <RS-id> acceptable risk` or `<RS-id> is acceptable risk`. Up to 10
finding IDs can be named in the same comment, separated by spaces or commas.
Each command is preceded by the standalone mention. The media sentence and the `RS-` override
require a maintainer or admin. The published review repeats those commands.
An override re-checks approval on this commit without a new AI review. Use
`@reviewsensei review status` to inspect the saved state, or `@reviewsensei verify`
to recheck approval. In v6, `verify` can start fresh bounded analysis if there
is no complete current review to reuse. An override
applies to the current commit only. A new push needs a new override.
Disposition reasons have a 512-byte limit.
`review continue` unpauses the session; it does not replenish an assessment
operation's resource allowance. These command IDs are distinct from the complete
64-hex finding IDs required by the proposed targeted assessment API.

Stored decisions and approval eligibility are separate writes. After recording
an exact-head decision, the hosted adapter updates its owned review summary with
GitHub's `PUT /repos/{owner}/{repo}/pulls/{pull_number}/reviews/{review_id}`
endpoint and verifies the resulting eligibility through readback. A failed or
conflicting update keeps the session decision but withholds approval; explicit
verification can reconcile the same stored decision later. Resolving every
finding does not turn partial analysis into a complete review. Corrected runtime
behavior requires a new hosted package release; changing a reviewed PR's source
does not replace the package installed by the reusable workflow.

## Authorized operator invocation

The command is `review-sensei github reply`. Its current help supports:

```bash
review-sensei github reply --generate --config <trusted-policy> \
  --repository <owner/repo> --pull-request <number> \
  --source-comment-id <id> --source-updated-at <exact-updated-at> \
  --head-sha <current-head-sha> --source-kind issue \
  --enable-reply --allow-write
```

For inline feedback use `--source-kind inline --root-comment-id <thread-root-id>`.
These placeholders describe an authorized operator invocation, not permission to
write to a historical PR. Authentication follows the configured existing
broker/OIDC contract; this example creates no new credential. The additional
`--enable-broader-review` flag needs trusted unified mode, automatic-review policy
and writes. It does not clear old findings by omission.

## Malformed provider JSON

The legacy human reassessment service can request one fresh JSON response when
the first response has invalid JSON syntax. It reuses the complete original
reference data and never sends the malformed output back as correction context.
Both calls consume the original call, byte, token and time allowances; a lower
budget can prevent the correction. Valid JSON uses one call. Invalid schema,
unsupported citations, oversize output and incomplete provider transport or
completion are terminal failures, without a syntax correction. Every corrected
decision still passes the same schema and literal evidence checks before any
reply or eligibility refresh can be published.

Failure messages report a closed reason code and, for JSON syntax, numeric
parser line/column/offset and response bytes, with correction/budget status.
They contain no source text, output excerpts or parser message. A syntax error
alone cannot prove that output was truncated; explicit incomplete or
length-terminated completion metadata is rejected by the provider adapter.
Provider adapters must enforce their transport and token ceilings. This local
reliability change does not activate a rich feedback route, grant durable
recovery, or change approval policy.

## Complete selection API: isolated implementation, integration pending

The opt-in queue owner also supplies `pack_queue_state` / `unpack_queue_state`:
a lossless bounded carrier for the complete original queue receipt. A trusted
host may use its existing authenticated inline manifest when the packed document
fits the existing future-growth allocation, otherwise retain partition storage
or refuse within the original allowance. [ADR 0084](adr/archive/0084-packed-assessment-queue-carrier.md)
and the [finite public continuation matrix](validation/public-feedback-continuation.md)
record actual local-ledger composition, source/generation refusals, accepted
replay without inference, and the remaining varied-100/rich-250 limits. This does
not enable selector or queue activation in the ordinary CLI/Worker route.

Epic [#238](https://github.com/malsabbagh/review-sensei/issues/238), lane
[#243](https://github.com/malsabbagh/review-sensei/issues/243), introduces
`feedback-v1` domain admission and hosted read-only adapter seams. The default
mention/CLI route selects the single trigger with the 32 KiB admission limit.
This lane alone does not enable long or multi-comment assessment in installed or
deployed consumers. Reader-first A/B/C integration and exact-head qualification
are required before those support claims.

The trusted host supplies an ordered tuple of `FeedbackReference(kind,
comment_id, updated_at)` values to `HumanAssessmentPublisher.load_feedback`.
The trigger must appear with its exact timestamp and authorized mention. Every
participant is reloaded through a canonical same-repository PR endpoint and must
be a currently authorized human User. The snapshot retains complete original
UTF-8 body, byte length/digest, numeric author ID, login, association and inline
parent identity. It binds repository, PR, base/head, ordered sources and explicit
full target IDs. Quoted prose, links and forged markers cannot select sources or
targets. C validates targets against the exact inventory; D does not resolve
display prefixes or invent a command syntax.

Finite **domain admission** ceilings are 32 sources, 65,536 UTF-8 bytes per source
and 262,144 total raw source bytes. No normalization or clipping occurs. These
ceilings are not promises that all admitted selections fit an execution: JSON
escaping, instruction/framing, inventory and complete diff bytes count against
the existing configured provider prompt ceiling. `FeedbackSelection.render_prompt`
preflights the complete selection plus supplied framing/data; overflow refuses
with `feedback_prompt_oversized`. A citation must occur inside one original body,
never across adjacent sources or generated framing. No fragment-only assessment
can certify a complete selected explanation.

`load_feedback` and `revalidate_feedback` require the same caller-owned
`before_read: Callable[[], float]` accounting seam. It charges each physical GET
attempt before dispatch and returns a timeout no larger than 60 seconds or the
remaining absolute caller deadline. The caller shares one read counter/deadline
with A/D/E metadata, parts, source and final fences. Revalidation creates no fresh
allowance. A selection needing 32 admission reads plus two complete revalidation
passes already needs 96 reads before inventory/evidence/finalizer work; it cannot
fit a shared 64-read envelope. The caller must refuse that operation rather than
skip fences. The existing 120-second execution horizon and 60-second acquisition
horizon remain separate; operation-wide consolidation belongs to A/C integration.

Reload **every** participating source before reply publication and again
immediately before accepted receipt/eligibility activation. Changed text,
timestamp, actor, inline parent, PR association, deletion or revoked authorization
invalidates the selection; a fresh source cannot inherit old decisions. Source
digests detect changes but do not authenticate authors or give approval authority.
GitHub lacks an atomic multi-comment read: these sequential fences reduce the
race window but do not remove it. Exact current head/base/latest authority must
also be fenced by the integration owner.

Shared evidence partition persistence belongs to A, complete inventory identities
to B, and operation/target/receipt accounting to C. This lane creates no alternate
part codec or authority store. Failed admission/fencing/prompt preflight leaves
prior authority and all pending obligations intact. Report reply delivery,
assessed/resolved/unprocessed counts and finalizer results separately.

## Explicit rich preparation helpers: activation still pending

The isolated source API now supports `HumanAssessmentPublisher.prepare_feedback`
with a caller-bound `FeedbackBudgetHttp`, or `before_read` supplied to the publisher
constructor. It selects the complete authenticated trigger by default, using the
already trusted kind, numeric comment ID and exact updated timestamp. The ordinary
`prepare` route and installed CLI defaults use the 32 KiB admission limit. No
conversation text, URL, marker, short ID or model output opts into rich selection.

For an operator-selected set, `FeedbackSelector` carries repository, PR, exact
base/head, the triggering `FeedbackReference`, ordered source references and full
target IDs. `FeedbackSelector.from_json(bytes)` accepts a closed document with
`interface: "feedback-selector-v1"`, `repository`, `pull_request`, `base_sha`,
`head_sha`, `trigger`, `sources` and `target_ids` only. Each reference contains only
`kind`, `comment_id` and `updated_at`. The parser accepts at most 32 KiB, refuses
duplicate/unknown fields, invalid UTF-8, duplicate source identities, ambiguous
prefix targets and more than 32 sources/250 targets. Bodies and authors are
reloaded; a selector does not attest authorization. Multiple source selection
requires explicit full targets under the reviewed engineering scope. Public CLI
exposure and activation still require coordinated product qualification.

The host can call `load_selected_feedback` separately for admission or
`prepare_feedback` for current inventory/evidence preparation. Direct rich
preparation authenticates every participant again, including numeric actors and
inline root, before using the selection. `PreparedHumanAssessment.feedback` is
passed intact to the core service or queue assessment and its validators. Publishing
checks all selected sources before replying and again before recording assessment
authority; broader publication uses the same `source_fence` helper. These calls
still need the coordinator's dedicated live-source broker grants and C's exact
inventory/operation receipt binding before public activation.

`FeedbackSelection.event_key` hashes a canonical document with domain
`reviewsensei:feedback-event:v1`, repository, PR and trigger `{kind, comment_id}`.
It excludes updated timestamps, source bodies/actors, order/targets and mutable
base/head. The coordinator scopes journal lookup to the original inventory.
An edit of the same trigger finds the existing event; a changed complete operation
binding refuses rather than creating a fresh allowance. A genuinely new numeric
trigger ID is a distinct event. `FeedbackSelection.digest` remains the unchanged
`feedback-v1` complete content/snapshot binding.

`authorization_document()` returns exactly `to_dict()` metadata with body omitted
from each ordered source, plus `event_key` and `selection_digest`. `total_bytes`,
each complete body length/SHA256, numeric author/login/association, exact timestamp
and inline root remain. This metadata is not a grant. The broker must independently
reload the exact canonical issue/inline endpoints, verify current human authority
and trigger OIDC login/numeric actor match, recompute the full selection digest,
and issue a fresh scoped consuming grant for each mutation. Raw body text is not
included in the attestation/ledger metadata.

The operation transport charges every GET/POST/PATCH/DELETE before physical
dispatch, including inherited evidence pagination retries, eligibility/finalizer
reads and reply/assessment writes. Pass the same original caller callback to all
source phases; the wrapper creates no phase deadlines, counter or retry allowance.
Use its inherited evidence methods without an additional `before_read` callback
to avoid double charging. Broker calls, source fences and storage-tail liabilities
must fit the same original host-owned envelope. D cannot consume an A storage-tail
ticket. Expired/exhausted callbacks refuse before transport; late responses refuse
without refund. An ambiguous write may already exist remotely, so reconciliation
must retain the original event, operation and failed attempt witness. Creating a
new budget during restart is unsupported.

### V6 read-only selection handoff

The hosted Python adapter also exposes `V6FeedbackSourceReader` in
`review_sensei_github.v6_feedback_sources`. A trusted host first resolves the
actual mention with `resolve_workflow_event`, then calls
`reader.load(token=..., repository_id=..., operation=..., selector=...)`.
Construct the reader with the operation's original `FeedbackBudgetHttp`
wrapping the canonical v6 GET transport. The v6 default mention and public CLI
still read only their original triggering source. There is no comment command,
URL input, workflow activation or separate evidence store in this handoff.

The reader loads only the exact selected issue and inline IDs, in supplied order.
It checks the triggering event's bound body, author ID, edit timestamp and root,
validates every selected comment's PR association and inline parent, and requires
both an authorized human association and live repository write-level access
(`write`, `maintain` or `admin`) from the read-only
[repository permission endpoint](https://docs.github.com/en/rest/collaborators/collaborators#get-repository-permissions-for-a-user).
The original one-comment route's authorization is unchanged. Missing or
unverifiable permission refuses the selected operation rather than weakening
authorization. The reader checks the open, non-draft, same-repository PR and
exact base/head before and after the pass. No ordinary conversation history is
loaded, and no bodies are clipped.

Use the selection's complete digest and ordered source metadata when binding the
existing target/attempt contract. Call `reader.revalidate(..., feedback=...)`
with the same selector, v6 event and original read budget before sending a reply
and before activating a receipt. A changed or incomplete source, revoked access
or changed snapshot invalidates the selection. GitHub reads are sequential,
not atomic. The caller still must prove the actual current finding inventory,
validate exact finding IDs, preflight the complete prompt and reconcile the
exact receipt through v6's existing coordinator. A successful read or source
digest does not clear a finding or grant write authority.

Synthetic source and installed-wheel fixtures exercise complete long triggers,
ordered selectors, stable edit lookup, both source fences, secondary source edits
and revoked authorization, whole-operation dispatch accounting, and preserved
legacy behavior. These fixtures do not establish broker deployment, durable
activation-tail recovery, live provider qualification or published product support.
