# PR autofix exchange v1

[ADR 0155](adr/0155-pr-autofix-exchange.md) proposes this interface.
These examples describe the contract. They do not establish installed,
hosted or publication qualification.

## Operator decisions under review

A repository starts disabled. Propose restricting requests to a human
with live write, maintain or admin permission on the base repository.
Use a newly created, unedited top-level PR comment on the trusted default
branch workflow, or an authenticated local request. A display label must
uniquely select a full finding instance. Re-read the original App review,
complete evidence, open non-draft PR, policy and actor before every effect.

| Enabled mode | GitHub comment | CLI equivalent | Maximum effect |
| --- | --- | --- | --- |
| `propose` | `@reviewsensei autofix propose RS-12ABCD` | `review-sensei autofix propose --pr OWNER/REPO#42 --head SHA --finding RS-12ABCD` | Retain a private patch for inspection |
| `explicit` (future) | `@reviewsensei autofix apply DIGEST` | `review-sensei autofix apply --proposal DIGEST --expect-head SHA --push` | Confirm the selected preview once |
| `apply` (later opt-in) | `@reviewsensei autofix RS-12ABCD` | A separately enabled, explicit one-command request | One correction after the explicit canary qualifies |

More permissive modes require separate owner approval. Allow inspection
without push intent. Never convert a preview into consent, replay an expired
request under a new key or start another fix in response to a review.
Only current verified or confirmed, unresolved, undisposed findings with
complete evidence are eligible. The original review remains unchanged.

## Wire format

All four documents are closed JSON objects. The distribution packages
[request](../src/review_sensei/schemas/autofix-request.schema.json),
[result](../src/review_sensei/schemas/autofix-result.schema.json),
[verification](../src/review_sensei/schemas/autofix-verification.schema.json)
and [proposal](../src/review_sensei/schemas/autofix-proposal.schema.json)
schemas. The [positive](../tests/fixtures/schemas/golden/) and
[negative](../tests/fixtures/schemas/negative/) examples use synthetic data.
Validate the schema and semantic bindings. An unsupported version or extra
field must stop before any new reservation. Never downgrade automatically.

Use UTF-8 JSON, lexicographically sorted keys, compact separators, raw
Unicode and no trailing newline when hashing a document. Permit strings,
booleans, null, safe integers (absolute value at most 9007199254740991),
arrays and objects only. Reject duplicate keys, malformed Unicode, floats,
depth above 64 and input or canonical documents larger than 1 MiB.
Digests are lowercase SHA-256 hex. Git object IDs use 40 lowercase hex
characters in v1. The golden request hashes to
`ec5cf37b64ae06173f2e35636a59909c06bbe4846b1f846e5a190bc8aa4d9a1b`.

1. Review freezes the base repository and PR, head repository and ref,
   base tip, merge base, reviewed head and tree, native review ID, complete
   result, full finding identity, evidence and reviewed diff. Bind the
   requesting actor and source, exact trusted policy, declared behavior and
   hash of the original independent check file bytes. Include resolved
   Code profile, model and configuration identity. No credential, command,
   local path, endpoint or grant comes from PR prose. The sole allowed
   effect is `propose`.
2. Enumerate sorted repository-relative regular files at the reviewed head,
   including Git blobs and modes. Allow at most 32 additional reads and
   1–20 writes. Require distinct canonical paths without case or directory
   aliases. Disallow hidden files and agent instructions. A write permits
   reading the original. Reject renames, new files, deletions, binary or
   mode changes and any subset or expansion of the declared write set.
3. The operation key hashes the entire request except `operation_key` and
   `expires_at`. The native request digest covers both. The first reservation
   fixes the latter digest including the UTC expiration in Unix seconds.
   Never refresh it in place. Expired evidence is ineligible even with the
   correct MAC. Restore the original receipt or reconcile an uncertain run.
4. Before implementation, the independent verifier records an expected
   failure on the original tree. A passing baseline disputes the claim.
   A missing observation, unrelated failure or unsupported environment
   cannot reproduce it. The native result identifies the keyed run,
   plan, configuration, proposed artifact, patch bytes and provenance.
   Requested settings, provider reports and independently verified facts
   are different evidence. Unobserved usage, effort and cessation stay unknown.
5. Compare the materialized candidate with the same frozen check and
   environment. Bind the original observation, run, exact patch, tested
   tree, regenerated Git diff and resulting blobs and modes. The receipt
   digest hashes all fields except itself. Require the expected behavior
   and regression checks to pass. Keep publication null and independent
   acceptance false. Recheck the unchanged suggestion rules including
   the 128 KiB limit. A verified preview still needs human inspection.
6. Review seals the full request, native result, verification receipt and
   both trusted build identities. The proposal digest hashes this body.
   HMAC-SHA256 covers the ASCII domain `reviewsensei:autofix-proposal:v1`,
   a zero byte and the canonical body. Use a host-private random key of
   at least 32 bytes. The trusted reader verifies this MAC, the selected
   proposal digest and all retained native observations against a fresh
   admission. A digest of the raw patch, the canonical Git diff or Code's
   own artifact cannot select a Review proposal.

Generate the reviewed diff between the merge base and head. For a
candidate compare the original head to the tested candidate. Use isolated
Git configuration with replacements, external diff and text conversion
disabled. Hash the exact bytes from the following comparison.

```sh
git diff --no-ext-diff --no-textconv --binary --full-index --no-renames \
  --no-color --src-prefix=a/ --dst-prefix=b/ --diff-algorithm=myers \
  --no-indent-heuristic -U3 "$old" "$new" --
```

## Outcomes and recovery

| Observation | Required next action |
| --- | --- |
| Verified proposal | Inspect the retained patch, original head, scope, before and after evidence and limitations. |
| Disputed | Keep the finding open and surface the contrary evidence for independent review. |
| Needs planning | State which extra path, decision, story or repository is needed. Obtain new scope before a separate handoff. |
| Stale or refused | Re-read policy, actor, PR and original evidence. Explain the failed binding. |
| Failed or incomplete verification | Retain the failure or unknown result. Withhold the proposal from apply. |
| Held or uncertain effect | Look up the original key and native receipt. Do not submit again or assume a lost response failed. |

Preserve the original finding, review, dispositions, native accounting,
manual Code workflow and existing Manager handoffs. A changed policy, lost
key, withdrawn access or changed head revokes eligibility immediately.
Disable admission for rollback. Retain the minimum reconciliation record
through the host's private retention window and longer for unresolved effects.
Expire sensitive files under the repository's approved retention policy.
Never restore eligibility from a copied comment, log, cache or artifact.

A future isolated publisher must reauthorize the exact proposal for one
same-repository, non-default branch at the expected head. Keep the configured
author or maintainer credential outside both CLIs' model and test processes.
Check actor, verified attribution, signing, DCO, native review, required
CI, QA and merge policy independently. No co-author identity is assumed.
