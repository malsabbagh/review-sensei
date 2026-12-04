# Reassess a finding that spans changed files

In a v6 pull request, reply with the existing targeted command and an explanation
of the change. If the contract spans several changed files, name the additional
files explicitly. For example:

```text
@reviewsensei reassess finding RS-abc123 commit <full current head SHA>
The producer validates the record before publishing it; the consumer validates the record before accepting it.
Evidence paths: ["src/consumer.py"]
```

The finding's own path is always included. This optional JSON array adds
repository-relative changed paths; it cannot remove an existing requirement.
It is scope, not evidence of a fix or permission to approve. Do not include
secrets. The bot authenticates the command and reads regular text changes at
the exact comparison snapshots, not whatever a mutable PR patch or a guessed
filename might contain. Missing files, opaque data and invalid declarations
keep the finding open. An unstated dependency cannot be established by the
model from a path name alone; add its changed path and explain the relationship.

Small joint groups are evaluated together directly. If the ordinary group
exceeds the per-request envelope, ReviewSensei checks **every byte** in bounded
parts tagged with path, offset and immutable group identity. A part check is
not a clearance: it must bind the exact part and quote a literal from it;
contradiction, missing coverage or invalid output withholds the group.
The final decision still sees **all** the original patches together, in order:
repeated complete lines can be referenced by index and repeat count without
dropping any data. It must cite current literal evidence for every required path
and the substantive human explanation.

If even the lossless joint representation or the permitted operation budget
cannot fit, nothing is cleared. In particular, unrelated independent verdicts,
file prefixes and a model summary do not prove a cross-file contract. This is
a per-decision model constraint, not an admission limit on a PR. No model or
budget is changed.

### If the targeted run stops midway

Open the **original Actions run triggered by the targeted comment** on the PR.
If the writer was interrupted **after the planner completed**, use **Re-run
job** on the downstream ReviewSensei **`v6`** job, not `plan`, **Re-run all
jobs**, or another CI job. The downstream job consumes the original planner’s
trusted policy commit. A new plan can resolve a newer default-branch policy.
For a reusable workflow, GitHub pins a specific-job rerun to the original
workflow SHA; rerunning all jobs can resolve a moving tag again
([GitHub’s rerun behavior](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#behavior-of-reusable-workflows-when-re-running-jobs)).

The correct rerun keeps the original event, GitHub run ID and comment ID and
increments the run attempt. The PR comparison, reusable workflow SHA, effective
policy and model plan must still match the bound evidence, not just the run ID.
A new comment (even with identical text) has a new comment ID. **Run workflow** starts a separate
dispatch. Neither is a way to resume or reset the budget of the original
operation.

With the GitHub CLI, identify the job in that original run and rerun only it:

```sh
gh run view RUN_ID -R OWNER/REPO --json jobs --jq '.jobs[] | {name, databaseId}'
gh run rerun --job JOB_DATABASE_ID -R OWNER/REPO
```

What the next attempt can prove from the PR determines what it does:

| What the PR can prove | What happens |
| --- | --- |
| Every completed part has a confirmed receipt; no provider request was in flight. | Re-read both Git snapshots, rebuild the prompts, verify the receipts and literal witnesses, then send only the outstanding parts and the final joint request. Keep the original call, byte and time allowances. |
| The completed joint result was durably saved. | Replay publication as needed; do not call the model again. |
| A part or the joint request was claimed, but its outcome was not confirmed. | The job reports `v6_reassessment_part_dispatch_unconfirmed` or `v6_reassessment_joint_dispatch_unconfirmed`. **Stop.** This attempt made zero calls; the lifetime charge is unknown. Even a part receipt whose cursor confirmation was lost cannot authorize replay. Keep the finding open for manual review; do not re-post or rerun hoping the charge disappears. |
| The original deadline expired, authority changed, or the anchor, cursor or a proof is missing or invalid. | Withhold the decision. Do not grant a fresh budget, recreate ledger evidence, or assume a previous writer did no work. |

The cursor is not a verdict. No raw source or response is stored in these
checkpoints. No external database, artifact, or automatic rerun is required.
A GitHub rate-limit pause during delivery of an **already retained** result is
a different case: follow the eligible time and original-run link in its
throttle summary. That link is not permission to repeat missing inference.
