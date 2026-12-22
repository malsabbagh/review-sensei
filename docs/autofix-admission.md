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
2. Compare the trusted default branch and configuration bytes with the
   enrolled policy. Read the current comparison and exact Git tree. Walk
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
5. Hold on a paused review, an active App check or owner, a pending write
   or an unresolved ledger hold. Repeat admission before dispatch and
   require the same immutable observation. A fresh permission denial or
   changed binding stops the operation. A duplicate event derives the same
   key and must use the original controller.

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
