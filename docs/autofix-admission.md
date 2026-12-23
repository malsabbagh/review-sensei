# Which finding can enter a repair preview?

ReviewSensei requires a trusted operator to enroll one confirmed behavior,
check, source scope and compatible review policy outside the PR. An eligible
human can then select that finding. No behavior, test command, endpoint,
permission or extra path is parsed from a comment. The first version
supports one writable existing file and up to 32 explicitly approved reads.
Keep integration disabled where that independent scope is unavailable.

## What the GitHub reader verifies

1. Read the requested open, non-draft PR. Require the expected head, a
   non-fork base, and the same repository on both sides. Refuse a default
   or base branch as the repair target. Verify the authenticated CLI human
   or original comment sender and current write, maintain or admin access.
2. Match the default branch tip to the operator's `policy_commit_sha`.
   Read `.reviewsensei.yml` at that commit and match its decoded SHA-256
   to the separately enrolled `policy_file_sha256`. The file alone cannot
   grant a repair. Read the current comparison and exact Git tree. Walk
   each path by its tree entry, refusing symlinks, hidden components,
   instructions, case aliases and truncated trees. CodeSensei must also
   verify the full Git diff and every selected blob on the clean source.
3. Restore v6 records only from the configured App and bot identity. Match
   the current native finding review to its exact intent, receipt, complete
   payload and detail parts. Compare the original native body and inline
   projection using the PR-level comments collection, which supplies the
   original anchor fields. Check that a selected inline thread is open
   and bound to that review and commit. A body-only finding comes from
   the same complete review evidence.
4. Resolve the label across the head's entire verified history. Require a
   current, freshly classified full instance with no matching disposition
   and no pending human assessment. A concern shared by two findings or an
   ambiguous short label selects neither. A carried item needs fresh
   assessment. A superseding native verdict invalidates the old selection.
5. Hold on a paused review, an active App check or owner, or an unresolved
   ledger hold for the current head. A pending App write on this PR blocks
   admission even after the head changes. Require a matching receipt or
   the App's proof that this exact write was never submitted or was
   definitively rejected. The proof requires the original owner, PR slot,
   writer epoch, generation, operation, head and payload. Conflicting
   evidence keeps the hold. Repeat admission before dispatch and require
   the same immutable observation. A fresh permission denial or
   changed binding stops the operation. A duplicate event derives the same
   key and must use the original controller.

The trusted caller supplies the enrollment outside the PR. The operator
pins the complete diff and independent check separately from repository
configuration. Both are part of the operation identity. The CLI authenticates
its human with GitHub and checks repository permission, the PR head and the
App-owned review just as the comment path does. A change of mode or evidence
cannot continue a saved admission. A command adapter must also parse the
pinned policy and verify that the enrolled mode is enabled before dispatch.

Receipts in the v6 ledger omit the head. Match exactly one intent for
each operation and writer epoch, require the same payload digest and
check its full head against the owner of that generation and lease.
A check and a review can share a lease while retaining separate operation
IDs. For legacy intents without a generation, require an App-authored
result whose recomputed payload digest, operation and full head all match.
A shortened head in an operation ID is insufficient. Missing, ambiguous
or contradictory evidence leaves the write unresolved.

The tree walk establishes path structure and captures the exact tree,
blob IDs and modes at the pinned head. An approved read and the write
can share a leaf name in different directories. The caller rechecks the
full observation before dispatch. CodeSensei independently verifies the
original Git diff and the selected bytes. The diff digest covers the
complete diff and cannot stand in for an individual blob ID.

The enrolled policy digest binds the enabled flag, mode, behavior,
approved paths, oracle, reviewed diff, and policy and evidence pins.
Expiry is checked on each request and excluded from this digest.
A changed digest cannot authorize a second dispatch. Keep the original
repository, PR, full head and finding reservation across a change of
credentials, mode or scope. Reconcile that operation before considering
a new authorization.

The reader shares at most 64 distinct tree reads across all approved paths
and accepts at most 64 components per path. The HTTP reader limits each
response to 512 KiB. Lists, review threads and check runs each have the
existing ten-page budget. Missing, inconsistent or excessive pages leave
the admission unverified.

## Interpreting refusals

| Diagnostic | What to do |
| --- | --- |
| `autofix_review_incomplete`, `autofix_ledger_unverified` | Reconcile missing or partial original evidence using the [review recovery procedure](approval-recovery.md). |
| `autofix_ambiguous_finding`, `autofix_finding_superseded` | Select the full current instance and inspect the whole review history. |
| `autofix_finding_disposed`, `autofix_finding_needs_assessment` | Preserve the disposition or request an independent assessment. A dispute leaves the finding open. |
| `autofix_comment_changed`, `autofix_permission_denied`, `autofix_policy_changed` | Check the live source, actor and policy. No cached grant survives a change. |
| `autofix_review_active`, `autofix_uncertain_review_effect` | Inspect the original operation before considering other work. |
| `autofix_needs_planning_confirm_additional_path` | Which additional path and behavior should be authorized? A broader architectural decision or linked story requires a separately approved plan. |

The default-branch policy commit, reviewed policy and configuration digests,
PR head, complete result, behavior and independent oracle must be attested
by the trusted enrollment. A new script, path or cross-repository question
requires a new decision. There is no implicit Manager handoff. The reader
performs only REST reads and the fixed GitHub review-thread GraphQL query.
No new App permission or workflow secret is required by this module.

See the [exchange](autofix-exchange.md) and [ADR 0155](adr/0155-pr-autofix-exchange.md).
