# ADR 0148: Separate the V6 stable release channel from source-built V6

Status: Proposed

## Decision

New GitHub App installs will use `review-sensei-v6.yml@v6-stable` after the stable channel is activated. Existing callers remain unchanged. Bare `v6` continues to build both wheels from its qualified workflow commit and can move independently of PyPI releases. There is no third channel or tag rename in this change.

Stable has one admissible wheel pair: the published core and GitHub distributions for the exact release candidate commit, authenticated by the existing PyPI release verifier. The stable run must bind the actual workflow commit, both artifact digests, package versions and publishing identities; it does not use the latest version or an ancestor release. A mismatched, missing, inaccessible or unverifiable artifact stops the run before review. Stable never builds from source. Existing coordinator repository, event, workflow, ref and commit authorization checks still apply.

## Promotion

Qualification in the public `malsabbagh/review-sensei-stable-canary` repository uses synthetic files only. Before promotion, bind the installed runner, clean and required-fix PR verdicts, exact PR heads, and negative artifact cases to the immutable candidate. Qualify the same released artifact pair intended for production. After promotion, run **both** cases again in fresh pull-request workflow runs through `@v6-stable`: clean `APPROVED` and required-fix `CHANGES_REQUESTED`. Verify the resolved reusable workflow SHA, the exact heads, and the same published wheel pair. Pre-promotion runs through the immutable release tag do not count as post-promotion evidence. [ADR 0176](0176-stable-setup-and-oidc.md) permits staging stable callers in draft setup PRs before activation. Keep stable admission disabled and those PRs in draft until the first promotion and both post-promotion checks succeed. Only the synthetic canary may qualify the release during this hold. An operator must verify both results before enabling admission and marking the setup PRs ready.

Record the prior stable reference, exact release candidate, immutable publication evidence, qualification result, and post-promotion check. If the new channel is unusable, hold admission. Restore the prior qualified reference only after the [rollback compatibility check](../releasing.md) passes for every installed caller. Automated post-publication promotion in `promote-v6-stable.yml` drives the synthetic canary with a fine-grained PAT (`STABLE_CANARY_PAT`) or optional separate canary-only GitHub App scoped exclusively to `malsabbagh/review-sensei-stable-canary` in the `stable-canary-driver` environment (rejecting classic PATs and any write/admin access to `malsabbagh/review-sensei`), keeping Release Marshal signing credentials strictly scoped to `malsabbagh/review-sensei` and gated by `V6_STABLE_AUTO_PROMOTION == 'true'` (or explicit `promote: true` dispatch). Production App activation and moving signed tags remain release operations, not implicit effects of ordinary source PRs.

## Negative acceptance cases

- Prior valid published pair with the wrong source commit.
- One matching wheel with one missing, invalid, or differently sourced wheel.
- Registry or attestation unavailable.
- Changed source-built policy supplied by a stable caller.
- Noncanonical caller or a ref/commit mismatch at the coordinator.
- Existing bare V6 caller stays source-built even without a matching published pair.
