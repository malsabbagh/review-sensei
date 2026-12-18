# ADR 0153: Admit one supplemental correctness read into the existing review

Status: Proposed

Date: 2026-12-18

Decision owner: ReviewSensei maintainers

Related issue and PR: Local maintainer request. No public issue or PR opened.

## Context

An independent, short prompt can notice a behavioral change missed by a broader
review. It can also repeat a finding or introduce a false positive. A reviewer
needs one set of actionable findings bound to the same snapshot.

## Decision and scope

Keep the default off. The normal analyzer accepts `--direct-correctness` or
`advanced.direct_correctness: true` in the trusted configuration. Embedders
can opt into `ReviewService(..., direct_correctness=True)`. The V6 fresh
analysis path reads the trusted setting and attests that one batch contains
the complete text inventory, including all original hunks. An individual batch
inside a larger review cannot qualify. The closed one-shot `--review-evidence`
operation, replies, persisted publication replay and workflow inputs are
unchanged.

Run the default lens stage first. Admit at most one extra request after fresh,
complete, fully enumerated primary coverage in one call. Require one unrenamed
text file, an added line, at most 12,288 UTF-8 bytes, 120 changed lines
(additions plus deletions) and three hunks. Stricter configured limits apply.
Skip custom stages, disabled correctness, external context, custom instructions
other than the fixed correctness scope, retries, expansion, active caches,
incremental work, receipt recovery and split batches. V6 inventory instructions
and an unused host evidence index stay out of the direct prompt. The local
caller is responsible for supplying the full diff.

Use the same primary route and shared tracker. Preserve configured decision
call, output and time allowances. Send the entire original diff in one request,
with no earlier reply, metadata or extra lens instructions. Cap the request
at 30 seconds and its response at 16 KiB within the remaining limits. Never
retry the supplement. Unknown consumption remains charged. A missed overall
deadline leaves the review incomplete.

Require a nonempty summary and an array of correctness comments with only
`path`, `line`, `body`, `blocking`, `severity`, `fix_effort` and `category`.
Apply native validation and the effective findings cap. Only changed right-side
lines can enter from this pass. Ignore the direct summary and reject the whole
reply on invalid structure or location. The model cannot submit a verdict or
supply evidence identifiers. Keep existing findings when the pass fails.

Collapse normalized duplicate text at the same anchor. Also recognize matching
sets of quoted code references there. For adjacent targets in the same hunk,
look for two shared identifiers from both sides of the edit, a shared removed
token and a shared introduced token. Require matching category and blocking
status for that comparison. A file-level primary finding only qualifies for
this comparison when the file has a single possible added target. Keep the
original instance. This lexical comparison can miss paraphrases or conflate
closely related defects. It does not prove semantic equivalence.

Append distinct findings, reconcile normal lifecycle records, and apply the
existing decision, admission and publication rules to the aggregate. A direct
finding may block or require a human decision under those rules. A clean
response has no independent effect. The direct pass cannot complete coverage,
retract a lens finding, publish an approval or create a second check.

## Consequences and alternatives

A second request spends time and may incur inference charges. Replacing the
lenses would remove coverage. A separate vote or check would give an optional
model response its own authority. A sixth lens in the original prompt would
expose the same context and instructions to both reads.

The work policy binds the opt-in, prompt, admission version and budgets.
Session replay includes CLI opt-in and configuration content. Existing
snapshot checks and approval recovery still apply. The outcome stage
`direct-correctness` records `clean`, `overlap`, addition and overlap counts,
`ineligible`, `budget`, `held`, `invalid`, `unavailable` or `late`.
`ReviewRun.direct_finding_ids` identifies additions before downstream selection.
Runtime IDs stay out of the published comment schema.

## Validation

Exercise service, CLI and synthetic V6 batch tests. Cover direct-only findings,
normal and high-signal admission, overlap, distinct findings at one location,
a clean supplement with a blocking lens, missing capacity, partial or stale
work, interrupted responses, replay without new inference and disabled parity.
Use independent behavioral tests to confirm model claims.

## Rollout and rollback

Enable per invocation or in a trusted configuration only after measuring
cost, additional confirmed findings, false blocks and duplication. Remove the
flag and disable the configuration to stop future supplementary calls.
Preserve completed evidence and use the normal exact-head recovery procedure.

## Follow-up

Evaluate additional self-contained changes on held-out repositories before
considering broader use. Track distinct root causes as well as comment counts.
