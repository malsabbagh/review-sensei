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

If the previous writer stopped **between confirmed requests**, redeliver the
same authenticated comment at the same commit. The new writer
rereads the PR and both Git snapshots. It reconstructs the exact prompts and
checks previously confirmed parts against their original GitHub comment IDs,
hashes, and literal witnesses. It sends only the remaining parts and the joint
request. Original call, byte and time allowances still apply; redelivery does
not buy another budget. There is no separate database or artifact to restore.

A checkpoint is *not* a verdict. It contains no raw source or model response.
A lost or ambiguous in-flight call, missing or changed checkpoint, changed
authority, or expired original deadline cannot clear the finding. A lost
in-flight response is not retried even if it might never have reached the
provider. This applies to the final joint dispatch too. A prior owner without a
confirmed anchor cannot prove that no earlier call was made. After a complete joint result is saved, ordinary V6 publication
can replay it without any new inference. This does not schedule a rerun,
resume an untargeted review, or substitute part summaries for joint evidence.
