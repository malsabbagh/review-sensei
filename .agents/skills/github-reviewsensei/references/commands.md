# Commands and verdicts

## Inspect before acting

Read the live PR's full base and head SHAs, draft state, exact-head native
reviews/checks, pending required findings and human decisions, and the relevant
Actions run. Use its plan and V6 job summary to distinguish coverage,
verification, provider failure, active writer, and failed or uncertain
publication. A comment-triggered run can have a default-branch Actions SHA;
check the head resolved by its planner and review receipt.

If the run is active, reconcile it rather than starting another run. If a PR
moves, refresh evidence instead of carrying an earlier disposition, receipt or
approval forward by assumption. A new branch push, local CLI review, resolved
thread, or green CI does not by itself provide native ReviewSensei approval.

## Supported V6 PR operations

Match the command to the installed caller and the exact workflow run attempt.
Open the attempt metadata in GitHub or, with existing read access, inspect it:

```bash
gh api "repos/$OWNER/$REPO/actions/runs/$RUN_ID/attempts/$ATTEMPT" --jq '.referenced_workflows[] | {path, sha}'
```

Use the `sha` from the entry for the ReviewSensei reusable workflow named by
the caller. If the recorded SHA identifies an annotated tag object, look up
that exact object in upstream ReviewSensei to determine the commit:

```bash
gh api "repos/malsabbagh/review-sensei/git/tags/$OBJECT_SHA" --jq '.object | {type, sha}'
```

Use the resolved commit only if it is unambiguous. The PR head, the caller
run's own `head_sha`, and where `@v6` points now are not proof of what
executed. Read `docs/approval-recovery.md` and
`docs/v6-joint-reassessment-evidence.md` in upstream ReviewSensei at the
verified workflow commit. Also check the caller on the trusted default branch supports that
operation and distinguish `@v6-stable` (published-only) from `@v6`
(source-built); a callable can support more commands than the installed caller,
and older callers may not recognize newer short aliases such as plain review
commands. If the recorded revision or the operation's support cannot be established,
inspect only. Do not try a live command to learn its meaning.

Use the installed caller's supported grammar. Post a new, unedited top-level
PR comment for commands below unless indicated; use an authorized human actor.
The command starts at the first character, with a literal `@reviewsensei`
mention. Post the command alone, not fenced, quoted, embedded in narrative, or
combined with another command. Targeted reassessment explicitly takes
evidence on the following lines. Do not assume that replying in a bot thread
without the mention will trigger the current V6 caller.

| Goal | Comment or action | Effect |
| --- | --- | --- |
| Inspect saved review state | `@reviewsensei review status` | No inference or review finalization; the bot can post a status reply when enabled. If no comment is authorized, inspect existing PR/Actions evidence only. |
| Reconcile native approval and cleanup | `@reviewsensei verify` | Reuses an authenticated, complete current review without inference. Partial or missing reusable results can start fresh bounded analysis, so do not use for a status-only question. |
| Start a full review (default) | `@reviewsensei review` (or `@reviewsensei review commit 0123456789abcdef0123456789abcdef01234567`) | Reviews the full current snapshot without the old incremental baseline. Uses a new bounded review; it does not waive coverage, decisions or required fixes. |
| Start a deliberate fresh review (alias) | `@reviewsensei rescan commit 0123456789abcdef0123456789abcdef01234567` | Alias for `@reviewsensei review`: reviews the full current snapshot without the old incremental baseline. Uses a new bounded review; it does not waive coverage, decisions or required fixes. |
| Review only authenticated pending text coverage | `@reviewsensei review remaining commit 0123456789abcdef0123456789abcdef01234567` | Confirm both the installed caller and resolved workflow support this exact operation, and that a verified current plan has pending text coverage. Retains prior completed coverage and findings. Not a repair for missing Decision verification or unverified ledger data. |
| Pause / resume a paused review | `@reviewsensei review pause` / `@reviewsensei review continue` | Applies existing operator admission controls; `continue` does not mean review remaining or reset a budget. |
| Discuss an individual finding | New inline reply with the explicit mention and factual evidence | A reply is not a disposition or approval. If there is an exact pending human finding, use targeted reassessment below. |

Use the **current** PR SHA instead of the synthetic example. For an authorized
manual fresh review, the official caller's **Run workflow** entry uses
`operation: review` and the PR number on the default branch. Do not request
remaining work without the compatible saved plan. A manual dispatch is new
review work, not a rerun of an old job. A rescan is not evidence that a previous
finding was fixed; preserve the history and assess any known unresolved claim.

For one pending human finding, use the exact ID, full current head SHA and
evidence below the first line. This can be a new PR comment or inline reply
when the caller and verified actor allow it:

```text
@reviewsensei reassess finding RS-ABC123 commit 0123456789abcdef0123456789abcdef01234567
The current validator checks the length before parsing. The focused regression covers the boundary.
```

Replace the example ID, hash and evidence. Do not pretend a note or local test
is already a recorded disposition. For additional changed files, use
[exact joint evidence syntax](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/v6-joint-reassessment-evidence.md)
where supported rather than asking for unrestricted context.

## Clear real blockers without hiding incomplete work

- For a real defect, report the finding and evidence. Only edit and test code
  if the user explicitly requested repairs; then inspect the new head's review.
  Keep optional notes distinct from required fixes and decisions.
- For an independently disproved finding, document the exact code/test
  contradiction. Do not infer a maintainer's risk decision. Use the documented
  `@reviewsensei override RS-ABC123 acceptable risk` form only through an eligible
  maintainer/admin actor after the human explicitly accepts the risk for those
  finding IDs and the full current head SHA. Use at most ten IDs per comment
  and recheck the head before posting. A push requires a new decision; this
  disposition is not an independently verified fix and does not clear other
  findings or coverage holds. Read back the recorded result.
- When an authenticated complete result is saved and only delivery was
  throttled, follow the original run's instructions for **Re-run job** at
  the stated time. It retains the original workflow and recovery identity.
  This is not interchangeable with a new rescan. Unknown dispatch or write
  outcomes, missing evidence and expired inference windows are reasons to
  inspect and repair, not repeated commands, deleting records, extending
  budgets, or accepting unreviewed work.
- Media acknowledgements, coverage-risk decisions, and historical recovery
  commands are separate procedures in the runbook, not default ways to clear
  a partial review.

## Read back the actual verdict

Check the ReviewSensei check **on the exact head** and verify the producing
App. For an auto-approval workflow, also verify the native App-authored
`APPROVED` review on that SHA and required thread state. Report the actual
run and native receipt IDs, not just a posted command or its summary.
A ReviewSensei check failure can represent required fixes; an action-required
check can represent missing evidence or a human decision. Read the
conclusion and stage diagnostic together. An advisory or read-only policy
does not promise approval. External CI and merge gates remain separate.

See [approval and recovery](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/approval-recovery.md) and
[human assessment](https://github.com/malsabbagh/review-sensei/blob/fbfb7e628b76a972d50f289207fb1f43bdce1010/docs/human-assessment.md)
for the reviewed revision's command and authority contracts. Before using an
operation, check the corresponding docs for the target's exact version if
it differs.
