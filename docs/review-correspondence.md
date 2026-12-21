# Do the CLI and App cover the same change?

[Review #733](https://github.com/malsabbagh/review-sensei/issues/733) is an
**offline comparison**, not approval. If a local patch has three hunks and the
hosted patch has four, both can still cover the same edits. A green check and
matching head are not sufficient: the approved review must cover the same PR,
base and immutable source as the CLI assessment.

## Reproduce the pilot

Use a clean environment containing the independently qualified core and hosted
wheels, Git and pytest. From the checkout:

```sh
python -m pytest tests/qualification/test_review_correspondence.py tests/core/test_plan_diff_inventory.py
```

The [fixture builder](../tests/qualification/test_review_correspondence.py)
creates two deterministic commits in a temporary Git repository. It reproduces
the [frozen bytes](../tests/fixtures/review-correspondence/v1/) and runs the
real read-only inventory operation. CLI result and outcome are synthetic native
records with zero provider calls. The GitHub facts are synthetic too. This
does not qualify a live route.

| Evidence | Expected result |
| --- | --- |
| Same patch with all three original hunks covered on both sides | `corresponds`, `identical` |
| Git splits the middle edit into two hunks; each side covers its own inventory | `corresponds`, `same-blob-edits`, both hashes retained |
| V6 reconstructs the patch from the same blobs without Git mode headers | `corresponds`, `same-blob-edits` |
| Edited string whitespace, omitted deletion on **both** sides, extra no-op hunk, missing or unsupported path | `held` |
| Wrong repository, PR, base, tree, approval, App, check, run, policy, receipt or incomplete coverage | `held` |

## Read a typed fixture locally

The [0.9.5 typed CLI](protocol/review/v1/typed-cli.md) keeps full coverage in
the original `legacy` result and the verdict in a separate `confirmed`
result. The [local reader](../tests/qualification/qualify_review_correspondence.py)
checks both against one explicit empty stage. To reproduce the check with
the installed wheels, run

```sh
python -m pytest tests/qualification/test_typed_fixture_facts.py
```

For a retained local fixture, call `typed_fixture_facts(root, admission=admission,
capture=capture)` from the trusted qualification checkout. Keep the original
`input.diff`, `config.yml`, `fixture.json`, `request.json`, `result.json`,
`outcome.json` and `typed.json` (the chosen `--review-evidence` path) together.
The runner must already have checked the wheel, candidate, policy and limits.
Supply its admitted request fields except the snapshot, including the
snapshot digest. For that same invocation supply the runner's observed
`exit_code` and the SHA-256 values under `result`, `outcome` and `typed`.
Never derive those observations from the sidecar. Missing or inconsistent
evidence raises `Hold`. Readback starts no review.

This returns separate analysis and verification facts for the fixture only.
The full comparison still requires its own pinned qualification request,
receipt, verdict on the original result and independent App evidence. A
typed capture cannot supply those records or establish correspondence.

## Compare `#772` closed envelopes with split typed-CLI and hosted App evidence

The `review-correspondence/2` binding combines the
[`sensei.review.request/1.0` and `sensei.review/1.0` envelopes](review-envelopes.md)
from [#681](https://github.com/malsabbagh/review-sensei/issues/681) / `#772`
with the `0.9.5` split typed-CLI capture (`result.json` carrying legacy
`coverage` without `review_verdict`, `typed.json` carrying the separate
`confirmed` `review_verdict` without `coverage`) and the hosted V6 App capture.
To reproduce offline with zero live provider calls:

```sh
python -m pytest tests/qualification/test_envelope_correspondence.py
```

Invoke the same isolated entry point with a `review-correspondence/2` trusted
binding:

```sh
python -I tests/qualification/qualify_review_correspondence.py \
  --repo "$GIT_MIRROR" --trusted "$TRUSTED_BINDING_V2" --evidence "$CAPTURES"
```

Retain these files in `$CAPTURES` by their original names:

- Shared candidate and hosted records: `candidate.json`, `candidate.patch`,
  `hosted.patch`, and `hosted.json`.
- Closed `#772` envelope and capability records: `capabilities.json` (must
  advertise `diff_inventory_v1`), `request-envelope.json`
  (`sensei.review.request/1.0`), and `result-envelope.json`
  (`sensei.review/1.0`).
- Split `0.9.5` typed-CLI capture: `input.diff` (must byte-match
  `candidate.patch`), `config.yml`, `request.json`, `result.json`,
  `outcome.json`, and `typed.json`. For `mode: "fixture"`, also retain
  `fixture.json` (and `config.yml` must equal `schema: 1\n`). For
  `mode: "live"`, omit `fixture.json` (`admission.fixture_sha256` must be
  `null`), pin `config_sha256` matching the exact retained `config.yml` bytes,
  and supply an explicit non-fixture `provider` (not `"fixture"`) and `model`
  (not `"fixture-v1"`).

The trusted `review-correspondence/2` binding pins `subject`, hosted App IDs
(`app_id`, `bot_user_id`, `review_id`, `check_id`, `run_id`,
`hosted_policy_sha256`, `hosted_sha256`), local route/policy/budget
(`candidate_repository`, `provider`, `model`, `stage`, `mode` in
`{"fixture", "live"}`, `generation_profile`, `requested_categories`, `budget`,
`cli_policy_sha256`, `task_context_sha256`), `invocation_id`,
`capabilities_sha256`, `request_envelope_sha256`, `result_envelope_sha256`,
`evidence_request_sha256`, and the runner-observed `capture` (`exit_code: 0`
plus exact byte digests for `result`, `outcome`, and `typed`). When `mode` is
`"live"`, the binding also requires `config_sha256` matching the retained
`config.yml`, rejects `provider: "fixture"` or `model: "fixture-v1"`, requires
`request-envelope.json` `qualified_route.mode == "live"` matching the pinned
`provider` and `model`, maps canonical backend aliases (e.g. `local-ollama` to
native adapter `ollama`) when verifying `result.json` and `typed.json`, and
requires `outcome.json` `response_bytes > 0` and a valid 64-hex
`response_sha256` in `typed.json`. Both modes preserve every closed `#772`
envelope check, including `publication_status: "not_requested"`,
`effect_certainty: "none"`, `recovery_state: "none"`, canonical
`inventory_sha256` / `decisions_sha256`, byte-exact `input.diff ==
candidate.patch`, full Git head blob verification for every postimage path,
hosted PR/base/merge-base/head/tree/App review ID/`APPROVED`/coverage/findings
checks, and immutable replay.

Every postimage path in `request.json`'s `snapshot` is verified against the
real Git blob at `subject.head_sha` in `$GIT_MIRROR`, so even an edit outside
hunk context holds. On success (exit `0`), the report emits `status:
"corresponds"` and a top-level `facts` object keeping every signal separate:

| Field | Meaning |
| --- | --- |
| `facts.corresponds`, `facts.mapping` | `true`, plus `identical` or `same-blob-edits` (both raw diff digests retained) |
| `facts.head_sha` | Pinned immutable head commit SHA |
| `facts.cli_assessment` | Envelope `verdict`, `verification_status`, separate `analysis_evidence_policy` (`legacy`) and `verification_evidence_policy` (`confirmed`), `exit_code`, and offline `provider_calls` |
| `facts.app_review` | Native GitHub App review `id`, `verdict` (`APPROVED`), `commit_id`, and `html_url` |
| `facts.check_run` | Linked `ReviewSensei` check (`check_id`, `check_name`, `check_head_sha`, `check_conclusion`) and Actions run (`run_id`, `run_head_sha`, `run_html_url`) |
| `facts.coverage` | Local CLI `cli_complete`, ordered `cli_paths`, `cli_hunks`, separate from hosted `hosted_complete` and `hosted_hunk_ids` |
| `facts.unresolved_findings` | Separate `cli` and `hosted` unresolved blocking counts |

A green workflow check, local CLI verdict, or `provider_calls: 1` run (whether
offline `mode: "fixture"` or `mode: "live"`) never substitutes for the native
GitHub App review. Missing or mismatched split evidence, missing
`diff_inventory_v1`, invalid `mode`, fixture provider/model or missing/wrong
`config_sha256` in `mode: "live"`, stale candidate/base/head/policy/context,
non-approved or recoverable (`resumable`/`paused`/`held`) envelopes, unknown or
non-`not_requested` effect/publication state, partial coverage, missing or extra
hunks, renamed/copy/mode-only/binary entries, tampered postimage snapshots,
outdated approvals, and unrelated checks all exit `2` with `status: "held"`.

## Handoff to the live evidence collector

[Review #682](https://github.com/malsabbagh/review-sensei/issues/682) and
[Manager #10](https://github.com/malsabbagh/manager-sensei/issues/10) must
authenticate the inputs **before** invoking this check. Use `review-correspondence/2`
for `#772` closed envelopes paired with the `0.9.5` split typed-CLI output
(with `mode: "fixture"` for offline vectors and `mode: "live"` with pinned
`provider`, `model`, and `config_sha256` for authenticated live captures; keep
`review-correspondence/1` for the original combined-result fixture vectors).
Do not collect live evidence or promote a candidate until the
corresponding trusted pins, installed wheel capability (`diff_inventory_v1`),
and independent native GitHub App readback are authenticated outside the
candidate checkout. Use a trusted complete
Git mirror, not the contributor's working copy or a shallow clone. Do not
execute a comparison script supplied by the candidate. From an approved
checkout, with private input and output locations:

```sh
python -I tests/qualification/qualify_review_correspondence.py \
  --repo "$GIT_MIRROR" --trusted "$TRUSTED_BINDING" --evidence "$CAPTURES"
```

1. Supply a separate trusted `review-correspondence/1` binding. The executable
   example is `fixture()` in the test. Pin the repository ID and full name, PR
   number, base, unique merge base, head and head tree, candidate SHA-256 and
   original repository identifier. Pin the admitted request and receipt bytes,
   installed core wheel, profile, provider, model, categories, context hash,
   budget, evidence policy, both trusted policy digests, App and bot user IDs,
   latest effective native review ID, linked App check and Actions run IDs,
   and authenticated hosted capture digest.
   **Never derive the pins from the evidence being tested.** Example pins
   generated by the test are only for its disposable repository.
2. Retain the seven files in the fixture directory by their original names.
   `candidate.json` is the complete clean `sensei.candidate/1.0`. The frozen
   patch spans merge base to head. Capture the original `inventory.json` with
   `review-sensei plan --diff candidate.patch --json --diff-inventory-only`.
   `request.json` binds the original candidate, raw diff and inventory hashes
   to the approved generation profile, provider, model, categories, context,
   policy, budget and wheel. `receipt.json` binds the request and untouched
   `result.json` and `outcome.json` bytes to native exit and outstanding work.
   Its effect concerns publication, **not** provider usage. These are narrow
   qualification vectors for [#681](https://github.com/malsabbagh/review-sensei/issues/681),
   not the public Sensei protocol or credentials for import.
3. Also retain `hosted.patch`, the exact ordered V6 combined diff, and
   `hosted.json` as in `hosted_capture()`. Obtain the original V6 inventory
   and canonical inventory digest, independently observed reviewed primary
   hunk IDs in file order, complete coverage, unresolved count, native App
   review and linked check/run facts from the authorized readback. Do not
   fill in missing reviewed IDs from the plan. Recheck PR identity and latest
   effective approval when accepting the result. A withdrawn review, base or
   head movement, missing capture, or uncertain linkage requires a hold.
4. Require exit 0 and `status: corresponds`. Preserve the report privately:
   it includes repo names, paths, review URLs and coverage but not source
   text. Exit 2 reports `held` with a bounded reason. Any other failure,
   absence of output or stale binding is also a hold. The check makes no
   network calls, does not run Review, and cannot approve or mutate a PR.

## Why the mapping works

Both serializations must independently account for every changed regular
file in Git's recursive merge-base-to-head comparison. The checker verifies
Git blob identities and modes, then uses V6's `BlobLineEvidence` to compare
both sides of each hunk and every unchanged gap, including the tail. It
requires the same old deleted and new added line positions for each path.
Each side has its own ordered inventory. Compare by exact path **between**
the two inventories; context size, hunk grouping and file order may differ.
Whitespace, CR, final LF and U+2028 inside source are significant. Neither
patch IDs nor a matching file count enter the decision.

Both V6 routes retain the `diff --git` file header. The V6
[blob materializer](../packages/python/review-sensei-github/src/review_sensei_github/v6_fresh_analysis/git_inventory.py)
prepends it to the `---`/`+++` body even when it omits mode and index lines.
A bare unified body is not a V6 capture. The test calls that materializer
against offline Git object reads rather than synthesizing the headers.

The CLI must cover **its own** exact ordered original paths and document-wide
`(index, path)` keys. Hosted Compare inventories use document ordinals;
blob reconstruction uses file ordinals. V6 primary review units use file
ordinals in either case. The checker recomputes each independently with
`compute_hunk_id`. Ambiguous ordinals or unsupported fragmentation hold.

This first slice admits only complete clean assessments with no outstanding
findings, no recovery work, no local publication and a policy-bound native
`review_verdict`. A successful default CLI exit can lack that verdict and
then holds. An explicitly pinned `legacy` evidence policy remains legacy;
an empty result never becomes evidence that a finding was verified. The App
must separately have a native `APPROVED` review on this head, a successful
ReviewSensei check and a linked run. Neither the CLI nor this command assesses
QA behavior.

Limits: a single SHA-1 history and merge base, 32 changed files, 1 MiB per
artifact or blob, 8 MiB total changed blob bytes, a 4 MiB report, and the
native inventory limits. Binary, rename/copy records, mode changes, nonregular
files, incomplete or ambiguous mappings and unrepresented decision or
publication states are unsupported. General transport and portable proofs
belong to [#683](https://github.com/malsabbagh/review-sensei/issues/683).
