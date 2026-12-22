# Qualify the installed changed-head carried intent

Run this from the qualification checkout with both candidate wheels installed by
their absolute filenames in a separate environment. Keep the wheels and the
selected source commit available. The runner verifies the archive hashes,
installed files, Git package trees and workflow source before running the fixture.
Use the checkout that contains the qualification scripts. They require a
readable Git checkout and a local source commit. Git replacement objects are
disabled for ancestry, package and workflow reads.

```sh
"$py" -m tests.qualification.qualify_v6_installed_candidate \
  --source "$source" --core-sha256 "$core_sha" --hosted-sha256 "$hosted_sha" \
  --check-contract ledger --changed-head-only
```

This scope selects two **current packed-primary** fixtures. Each moves a real
disposable Git repository to a second immutable head. The moved save must still
match its original open finding; the similar delete must get its own finding.
A verifier response for the prior head must leave the original finding open.
Neither case may approve. The simulated App posts its normal ledger records
and exactly one `packed-carried-finding-intent-v1` before the verifier call.
That part must belong to the exact run, head and operation and name the persisted
physical plan and its inputs. A separate, later saved disposition must identify
the verified prior and its original thread. The intent itself is not a verdict.

A second installed process gets the identical event and inputs: no inference,
no writes, unchanged comments, reviews, threads and check. Controls modify
copies of the first readback, not the Git fixture or the application: missing,
duplicate, untyped, wrong-owner, wrong-head or misbound records must fail.
The controls also change the remaining calls, output bytes and deadline
individually, recomputing the intent binding each time. The separate dispatch,
output and plan records must expose each mismatch. The runner checks the saved
payload digest and the prior thread's original finding instance as well.
GitHub and model traffic use deterministic fixtures. Hosted review and native
approval are verified separately.

The ordinary unscoped `--check-contract ledger` also uses the current proof on
the convergence journey: no intent without a prior, one intent on each changed
head, including the eligible head that also publishes an approval. Only the two
documented pre-packed candidate pins or **positive** Git ancestry at or before the
last pre-#722 main commit select the older ledger expectation. A shallow checkout
or a missing boundary commit keeps the modern checks and emits a diagnostic
when the historical ancestry cannot be established. The
explicit `--changed-head-only` scope always requires the modern proof. The
existing installed-wheel CI job includes that focused check.

The original [signed 0.9.1 release](v6-0.9.1-pr-replay.md) and
[earlier check-ledger candidates](v6-installed-acceptance-2026-12-02.md)
predate the [packed intent introduced in #722](https://github.com/malsabbagh/review-sensei/pull/722).
The packed-primary budget fields used here were refined by
[#725](https://github.com/malsabbagh/review-sensei/pull/725) and
[#734](https://github.com/malsabbagh/review-sensei/pull/734); this does not qualify
every transitional release. Use historical wheels with their original, versioned
qualification fixtures and recorded expectations. The modern scope does
not infer its protocol from the number of comments a candidate happens to emit.
