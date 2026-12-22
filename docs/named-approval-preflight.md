# Native reviewer preflight for Sensei

`scripts/ci/named_approval_preflight.py` answers a narrow question: **which named reviewers currently approve this exact PR head?** The existing App check can turn green before the App posts its native GitHub review. A successful check or a review comment alone is not an approval.

| PR author | Required native `APPROVED` reviews on the current head |
|---|---|
| `malsabbagh` | `reviewsensei[bot]`; no owner self-review |
| Any other user or bot | Both `reviewsensei[bot]` and `malsabbagh` |

The decision binds numeric repository, owner, App and bot IDs, not simply display names. It requires an open non-draft PR targeting `main`, an independently successful original `ReviewSensei` check from App 4619866, current actionable verdicts from the named accounts, and no other open PR sharing the head. The preflight reads the metadata twice, compares the full open-PR ID/head inventory, and checks the target head once more. Peers must target the same **base repository**, but their source branches can be in different forks: a commit check on the base repo does not distinguish those forks. Per reviewer, we take the most recently submitted decisive native review across commits and require it to approve this head; conflicting verdicts with the same submission time hold. A permission error, incomplete pagination, dismissal, stale review, ambiguous check or moving input holds. Output contains IDs, not PR content. Regular CI and GitHub's code-owner/fresh-review rules remain separate requirements.

### Shared commit rule (intentional hold)

Within one **base repository**, if **any** other open PR has the same head commit as the target, the decision must be `hold: missing_or_shared_head`, **regardless of the source/head repository, author, branch, or draft status**. Hold both PRs even when each has the right named approvals. This is not a finding that either change is incorrect. It means a commit-only status would be ambiguous. Do not filter peers by `head.repo` to turn that hold green.

| Target PR | Another PR | Shared-head gate |
|---|---|---|
| Only open PR with this SHA | None | Continue to its named reviews |
| Base repo A, SHA X | Open in base repo A, SHA X, **another fork** | Hold |
| Base repo A, SHA X | Open in base repo A, SHA Y | Continue |
| Base repo A, SHA X | Open in **another base repository**, SHA X | Outside A's commit-check scope |

## Run a read-only observation

Pick an open PR, copy its exact head, and run from a trusted checkout:

```sh
python3 scripts/ci/named_approval_preflight.py malsabbagh/qa-sensei 42 FULL_40_CHARACTER_HEAD
```

The five repository choices are the four Sensei repositories and the stable canary. The **Observe native review approvals** workflow accepts the same inputs on ReviewSensei's default branch. Its token is read-only; it fetches GitHub API metadata only. It never runs a fork's code, consumes uploaded artifacts, changes a review, or moves a branch. Exit 1 means hold; exit 0 means that the named approvals were **observed**, not permission to merge. A green dispatch job belongs to the workflow's commit, not the target PR: **do not add its job name to any ruleset**.

## What can be enforced, and what cannot

These user-owned repositories retain native one-approval, code-owner/fresh-review and required CI rules. This preflight does not change them. GitHub's [available rules](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets) do not allow named team reviewers on user-owned repositories. A repository ruleset can bind a status check to its app and commit, not to a specific pull request or the instant of merge. A second PR can use the same SHA; a review can also be dismissed between observation and merge. A distinct check that simply reports this snapshot cannot provide a strict per-PR guarantee, even with webhooks and multiple reads.

Before publishing any additional *advisory* check, qualify a separate check identity in the existing Action's single-writer/intent-and-receipt path. The broker must not post checks, and no GitHub App private key should be copied into Actions. New heads, open/reopen/close/retarget and review submit/dismiss must trigger trusted reconciliation; redelivery and loss need independent recovery. Temporarily block on conflicting shared heads; never convert uncertainty to skipped/neutral or reuse a green check from another PR. Keep the preflight and all normal GitHub protections in place. If strict merge-time identity is required for every merge including the web UI, do not represent a commit check as that control. Evaluate a merge-path restriction with the owner before changing who may merge.

## Go/no-go canary

Use disposable PRs in the stable canary repo, with no merge or tag movement.

1. On an owner-authored PR, observe a hold before the App reviews and an observation with its native review ID afterward. A plain comment, neutral or skipped check is not enough.
2. On a second-author PR, record a hold with only one named approval; after both native reviews, verify both review IDs in GitHub.
3. Dismiss an approval, submit changes requested, and push a new head. Each must invalidate the old decision; real approvals on the new head must restore it.
4. Repeat with a fork and two distinct PRs sharing the same head. No fork code should execute, and neither PR can lend the other its approvals. Simulate a lost event, failed read, and ambiguous write before accepting any writer.
5. Record repository ID, PR number, head SHA, native review IDs, original App check ID and result. If the publisher, negative cases, or merge-time semantics are unproven, leave enforcement unchanged.
