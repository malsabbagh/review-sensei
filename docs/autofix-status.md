# Observe a corrective commit

`review-sensei-github autofix-status` reads evidence for one publication.
It never invokes a model, pushes, starts a workflow, publishes a check,
approves, dismisses, resolves a thread or merges. Repeating the command
rechecks the original effect. [ADR 0160](adr/0160-autofix-status-observer.md)
describes the trust boundary.

## Inputs from a trusted host

Use an independently verified checkout and installed pair. Keep the evidence
private and outside the candidate. The host must supply the expected manifest
digest and new commit separately from the evidence directory. Never derive
either trusted input from the directory under inspection.

| File | Required evidence |
| --- | --- |
| `request.json` | Exact original `sensei.autofix-request/1` from the proposal |
| `verification.json` | Original independent verification with the expected baseline failure, passing candidate and tested tree |
| `authorization.json` | Exact authorization envelope including its authentication code |
| `publication.json` | Original CodeSensei `receipt` object including its body, digest and authentication code |
| `status.json` | Host-curated metadata bound to the external SHA-256 of these exact file bytes |
| `responses.json` | Only for synthetic receipts. Ordered, digest-pinned offline responses through the GitHub HTTP reader |

The host must authenticate the authorization and proposal before curating
the record. The observer checks their digests against the retained request,
verification and publication. It checks the publisher HMAC with a dedicated
32–64 byte raw receipt key stored in an operator-owned, private regular file
outside the evidence directory. The reader requires POSIX ownership checks
and holds if a file changes during a read. Keep that symmetric key with the trusted
verification host. Anyone possessing it could also create a MAC. Never put
the publisher PAT, proposal key, authorization key or a receipt key into a
PR, fixture transcript, model input or status report.

The closed manifest uses `schema = reviewsensei.autofix-status/1` and requires
each field below. All GitHub IDs are positive integers. Use full lowercase
commit IDs and digests.

- `repository`, `repository_id`, `pull_request`, `pull_request_id` (database ID),
  `base_ref`, `base_sha`, `head_ref`, `expected_head_sha` (old head) and
  `commit_sha` (new head) identify the exact change.
- `receipt_digest`, `proposal_digest`, `authorization_sha256`, `request_sha256`
  and `verification_digest` identify the independent records. The authorization
  digest covers the whole envelope. The authenticated publication binds the
  confirmer, source, branch and tested tree.
- `reader_id` identifies the enrolled independent GitHub read account.
  `review_workflow_id` identifies the expected Actions workflow.
- `require_signature`, `require_dco` and `require_last_push_approval` are
  booleans. `signoff_sha256` and `coauthor_sha256` are null when absent or
  the SHA-256 of the exact independently approved UTF-8 trailer line without
  its line terminator. The final trailer block must use the exact spelling
  `Signed-off-by: ` or `Co-authored-by: ` followed by the authorized identity.
  A different case or space before the colon cannot establish authorization.
  The reader also checks for duplicates and forbidden variants regardless
  of case. No identity or sign-off is inferred.
- `code_owner_ids` lists the required independent code owners.
  `required_checks` lists every mandatory Actions check. Each entry has
  `kind` (`ci` or `qa`), `name`, `app_id`, `workflow_id` and `target`
  (`head`, `test_merge` or `merge_queue`). Include at least one CI check.
  Preserve the repository's protections independently.
- `fixture_sha256` is null for a live receipt. For synthetic publications
  pin the bytes of `responses.json`. Synthetic and live inputs cannot be mixed.

The distinct delegated authorization requires its own schema, delegation
digest, prior qualification digest and original comment. It shares the same
proposal publication key. Its source is always reported as
`delegated_issue_comment`. The authenticated publication receipt binds
`authorization_sha256` to the entire authorization envelope, including both
digests. This verifies which authorization the publisher used. It does not
independently qualify delegation or prove an explicit human inspection.

## Invocation and interpretation

For an approved live read, provision only the independently enrolled
read-only account through `REVIEWSENSEI_AUTOFIX_STATUS_TOKEN`. The observer
checks its numeric identity. It never falls back to a workflow token or PAT
from the publisher. This command grants no permissions. Run in a clean
trusted process without any provider or publisher credentials.

```sh
review-sensei-github autofix-status \
  --evidence "$PRIVATE_EVIDENCE" --expect-sha256 "$TRUSTED_MANIFEST_SHA256" \
  --expect-head "$CONFIRMED_NEW_COMMIT" --receipt-key-file "$HOST_RECEIPT_KEY_FILE"
```

Exit 0 means that the independent live gates were observed. Exit 1 covers a
pending or failed gate and every completed synthetic example. Exit 2 holds
unknown, changed or unreadable evidence. The summary reports the first
reason at the highest priority, in order of `unknown`, `failed`, then
`pending`. Inspect `gates` for every observed blocker. A missing receipt after a lost
acknowledgement requires readback by the original publisher. Do not repeat
application to obtain a receipt.

The observer follows the [named native preflight](named-approval-preflight.md)
within its five-repository scope and checks all open PRs for a shared head.
It also checks the v6 operation marker on the App check and the current native
review. A partial or ambiguous success cannot satisfy the control. Human
gates, unresolved threads and GitHub protection status remain independent.
Keep the separate preflight and ordinary repository gates in place.

All three PR reads must agree on the PR identity, open and ready state,
branches, repositories, base and head commits, author and any required test
merge commit. Changes to display fields such as title or avatar are harmless.
The reader checks protection and review decisions separately.

Both paginated reads must return HTTP 200 on every page and agree on the
set of IDs. Workflow and check runs must also match their reported totals.
The reader checks for an empty next page after a full final page. Review
and event lists have no total count. A consistently omitted row cannot be
detected from those lists alone.

Only a reviewer's latest verdict across all commits can count toward
approval. It must apply to the current head and follow the unique verified
push. Equal timestamps are insufficient. Completed checks need both a
start time at or after the push and a completion time at or after the start.
Missing times leave freshness unknown.

A later push, deletion or recreation of the same branch makes
the original push ambiguous even if the PR shows the same commit again.
When an earlier ReviewSensei review of that commit is dismissed, the reader
also checks the PR's issue events. Each matching dismissal must be recorded
after or at its own submission and strictly before the current approval.
Dismissal of an older commit's verdict does not revoke the current
commit's independent approval.
Unavailable or conflicting dismissal history leaves approval unverified.

The reader compares [push events](https://docs.github.com/en/rest/using-the-rest-api/github-event-types#pushevent),
[Actions runs](https://docs.github.com/en/rest/actions/workflow-runs),
[check runs](https://docs.github.com/en/rest/checks/runs) and
[PR metadata](https://docs.github.com/en/graphql/reference/pulls).
A generated test merge or single-PR queue commit must be the current
candidate and have the exact base and head as its two parents. A missing
event, requested Actions approval, skipped result or inaccessible queue
evidence must remain visible. No output confers permission to merge.
Stop invoking the command to disable observation, preserving receipts
and holds for recovery.

## Local qualification

On CPython 3.12.13 the installed local candidates replayed a synthetic
CodeSensei publication against 26 read-only GitHub requests per observation.
The console entrypoint ran twice and the module once. Their reports were
byte-identical and explicitly unqualified. A changed enrollment digest
exited 2. These source-built candidates include the #815 contract on the
`d0e520c8` observer baseline.

| Local artifact | SHA-256 |
| --- | --- |
| Core 0.9.6 wheel | `97dfa11976d4aea1c60878e125fc0b851d9e493eaaac074ca58892d92a513e7c` |
| GitHub 0.3.41 wheel | `835455f13bf196b626e53db6fc0fe8216cec9f504c95bf4e7a8d91e8eaef5c06` |
| Synthetic CodeSensei publication body | `0f46ee5f6dd763b245749aaa98fb4a37c0d3c2d3196aaa4bb4885d4e60c0cf08` |
| Synthetic observation including final LF | `682d891bb18d809151bb6b6893728d97b9d1482dfa74440a169498749cdbc53f` |

Run `python -m pytest tests/github/test_autofix_status.py tests/workflows_and_release/test_named_approval_preflight.py`
for independent synthetic controls. No live caller or hosted runner was
qualified. The separate authorized trial still needs one confirmation and
one corrective commit, fresh independent review and CI, and an independently
introduced defective control receiving native `CHANGES_REQUESTED`. Retain
sanitized PR, commit, event, check, review and run IDs and links for both
outcomes, plus exact caller, runner and package identities. Do not merge.

## Repeat the installed handoff

Run the [installed publication check](autofix-publication.md#installed-synthetic-check)
from the same trusted source tree. Its synthetic status helper opens the
actual authenticated publication, checks the disposable Git receiver and
uses `write_status_bundle` to create a private, pinned evidence directory.
The read identity is independent. The test uses no real GitHub endpoint.
The only additional fixture subject is `example/rules` with repository
ID 101. Both a bound transcript and an authenticated synthetic receipt
are required. The live repository allowlist is unchanged.

The test deliberately withholds the push event. An unchanged commit and a
valid receipt must still leave the required follow-up gates pending. The
helper repeats the independent reads in another process, checks byte
identity and refuses an incorrect expected head. See the separate
synthetic full-history tests for the complete positive gate matrix.
