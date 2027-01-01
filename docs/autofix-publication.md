# Confirm a repair preview

This is an optional, disabled-by-default boundary for the trusted controller.
It requires a compatible standalone CodeSensei publisher. A preview remains
available for manual use when there is no enrolled writer. No existing
ReviewSensei installation gains branch-write access.

The installed hosted fixture reads each event once and accepts only
synthetic hosted enrollments for both preview and publication. It checks
the publisher route before opening publisher keys, including when reading
an existing receipt. The ordinary review workflow has no enrolled writer.

## What the human confirms

Inspect the private preview, including its repository, PR, branch, complete
original head, finding, expected behavior, affected paths, proposed diff and
the results of the independent checks. Use the digest of that **whole
preview**. The patch digest alone cannot select an authorization.

The explicit command forms for a qualified installation are

```text
review-sensei autofix apply --enrollment "$CONTROL" --proposal <proposal-digest> --expect-head <original-head-sha> --push
@reviewsensei autofix apply <proposal-digest>
```

The second form is a new, unedited PR conversation comment by a currently
authorized human. The trusted host derives the expected head from the selected
preview and rechecks it against the live PR. A PR comment is public to everyone
who can read that PR. Keep the private record, keys and credentials out of
comments, logs and artifacts.

## Enrollment and handoff

1. The operator pins the two builds, the installed publisher executable and
   digest, the pre-existing private publisher State, supported route, test or
   live qualification, publisher and committer accounts, expiry and signing
   requirements outside the checkout. A local route targets a trusted bare
   receiver. It cannot represent a hosted GitHub push or receive an issue
   comment. The hosted route requires its own separately authorized publisher.
2. The Review owner reopens the retained native result, exact bytes, baseline,
   candidate and signed preview. It checks the current human, source, policy,
   finding, dispute state, Git evidence, provider configuration and permission
   again. A changed input stops the request. Any broader change needs a new
   human decision.
3. The owner signs a single `sensei.autofix-publish/1` authorization covering
   the actor, source, confirmation time, original request, review policy, head,
   branch, proposal, verified tree, verification digest, ordered changed paths
   and expiry. Keep the preview, authorization and receipt keys distinct. The
   publication key depends only on the proposal digest and publication protocol.
   All commands for this preview must preserve the first authorization.
4. Persist that exact authorization before dispatch. Only the authorization and
   sealed proposal are sent in private files to the pinned `autofix-publish`
   executable. The subprocess gets a fresh working directory and an allowlist
   of environment variables. It receives no caller tokens. An independently
   protected Code owner must provide its own fresh preflight grant and checked
   postimages. No PAT belongs in ReviewSensei, a model process, the PR checkout
   or the preview record. Existing App permissions stay unchanged.
5. Code owns the sole conditional append to an existing branch. Its authenticated
   receipt binds the exact authorization and records publisher, author,
   committer, signature, DCO and any separately verified co-author. Signing a
   receipt does not sign a Git commit or certify DCO. Do not configure a
   co-author before the owner independently verifies the account.

The owner must maintain an isolated, immutable installation and a single
durable publisher State for the repository. A launcher digest alone cannot
attest the installed interpreter, dependencies or filesystem. Provisioning,
live authority and deployment remain separate operator decisions.

## Publisher readiness and inspection

Use the [private preview](autofix-preview.md) and [operator controls](autofix-publisher-control.md)
with the same subject root. A fresh confirmation prepares the original
sealed proposal, authorization and authenticated claim in one private
directory. After flushing the three files, the owner renames the directory
to `.handoff` under the subject lock. This is the point at which the
confirmation takes effect. The owner rechecks admission, records the same
claim in `.confirmation` outside the directory and installs the complete
directory as `publication/` before any dispatch. The store must support
hard links on the same filesystem. The owner links the complete witness
without replacing an existing file and checks that the temporary link is
gone. A remaining second link puts recovery on hold.

A missing independent acknowledgement returns
`autofix_publisher_not_ready`. The operator must register the exact
grant and verified postimages. Resume with the original command or delivery.
The comment ID and original creation time are part of a hosted confirmation.
A changed timestamp is a different confirmation, even on the same comment.
No other confirmation may take over this proposal. Before sending, the
controller rechecks the live source, permission, policy, enrollment and
publisher readiness. It writes two durable dispatch markers. Either one
requires read-only reconciliation, even if no response arrived.

Use the following command to read the original publication without any
permission to send it.

```sh
review-sensei autofix reconcile --enrollment "$CONTROL" \
  --proposal "$PROPOSAL_SHA256" --expect-head "$ORIGINAL_HEAD" --json
```

For `apply` and `reconcile` with `--json`, check `schema` before reading
publication fields. A `sensei.autofix-publication-observation/1` result
includes the operation key even while waiting for the publisher grant.
If the command cannot return a checked observation, it emits
`sensei.autofix-observation/1` with only `schema`, `state` (`held` or
`refused`), `reason` and `next_action`. A lost acknowledgement can produce
this shorter response after a write. Use `reconcile` to check the original
operation before taking further action. Both commands exit 0 for
`confirmed` and 2 otherwise.

A confirmed result records the commit and authenticated receipt in the
private store. Review, CI, owner approval and merge remain independent.
The command reports an advancing branch separately from the recorded commit.
If the publisher first refused, held or reported a discrepancy, the private
store retains that status and bounded reason separately. The CLI reports
this history as `first_observation` alongside the current result. Only an
authenticated confirmation can establish a commit.

## Installed synthetic check

Use the [preview qualification arguments](autofix-preview.md#reproduce-the-synthetic-check)
with `tests/qualification/qualify_autofix_publication.py` and a publisher-capable
Code build. The temporary receiver is a local bare Git repository. The
fixture inspects the patch, exercises missing consent and a missing
acknowledgement, independently exports checked native postimages and
verifies one commit with the expected parent and tested tree. Repeated
commands after disablement must return the same receipt.

## Recovery and rollback

- **Interrupted preparation.** Temporary files created before the rename to
  `.handoff` have no authority. A read-only request with no recorded history
  reports `autofix_publisher_history_missing`. A fresh human request and
  current admission are required to prepare a confirmation.
- **Interrupted installation.** A complete `.handoff` is the original
  confirmation even if the external witness is still missing. Reconciliation
  checks it in place and reports the publisher as not ready. Repeating the
  original command rechecks admission before installation. It cannot replace
  the confirmation, extend its lifetime or skip the independent grant.
- **Damaged history.** Missing documents, a partial or contradictory witness,
  simultaneous staging and installed directories, or dispatch evidence beside
  a staged handoff stop recovery with `autofix_publisher_history_changed`.
  The installed directory requires the external witness. Its inner claim
  alone cannot prove that installation finished. Earlier complete records
  with just the external claim still work. Preserve surviving evidence and
  restore only the original bytes. Never delete a claim or reconstruct an
  authorization from a new confirmation.
- **Unavailable, stale or revoked before dispatch.** Retain the preview and
  existing evidence. Recheck the operator enrollment and current PR. Never
  generate another implementation from a rejected apply.
- **Uncertain or missing acknowledgement.** Preserve the original authorization,
  operation key and publisher State. Use the publisher's read operation with
  the original authenticated inputs, even after expiration or disablement.
  Even one dispatch marker requires this read. If the publisher has no
  observation yet, preserve that first response and the original intent.
  A discrepancy identifies a mismatch without a confirmed commit or receipt.
  Compare the independently observed head and original evidence with the
  operator. A second confirmation cannot authorize another attempt.
- **Confirmed.** Show the original head, recorded commit, proposal digest,
  receipt digest and separately observed current head. The reader checks
  the entire saved result against the original authorization, including the
  recorded head and current flag at that time. A later observation may change
  the current head, but it must return the same receipt. Report fresh review, CI and any native approval
  as pending until each is independently observed on the new head. Never
  dismiss reviews, resolve discussions, approve or merge here.

Disable admission and revoke the publisher's grant to stop pending changes.
Retain the installed reader, private verification material, receipts, holds
and usage history. A committed change requires a separately authorized revert.
See [ADR 0161](adr/0161-explicit-autofix-publication.md) for the decision.
