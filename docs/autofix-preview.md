# Inspect one PR repair privately

The default is off. A maintainer can enroll a single
[eligible finding](autofix-admission.md) and an independent expected
behavior. ReviewSensei calls the standalone CodeSensei CLI directly.
Ordinary review has no new runtime dependency. This feature has synthetic
qualification only. A released pair and a live coding route remain unproven.

## Run the commands

Use a trusted working directory, the installed Review CLI and a dedicated
operator enrollment. Keep the patch in an existing private directory
outside all checkouts, control directories and environments.

```sh
review-sensei autofix doctor --enrollment "$CONTROL" --json
review-sensei autofix propose --enrollment "$CONTROL" \
  --pr "OWNER/REPO#42" --head "$FULL_HEAD" --finding RS-12ABCD --json
review-sensei autofix inspect --enrollment "$CONTROL" \
  --proposal "$PROPOSAL_SHA256" --expect-head "$FULL_HEAD" \
  --output "$PRIVATE_DIR/new.patch"
```

Doctor reports the selected profile, authentication mechanism, context,
execution and inference locations, limits and any scope warning. It
checks the pinned wheels and inspects the installed capabilities without
contacting a model. A grant at or past expiry holds the check. The
operator must establish the current credential grant separately. The
preview performs fresh reads. The original check must fail as expected
before one submission. A fresh verification must pass on the complete
candidate, including the unchanged controls. The initial check supports
top-level JSON fields only. No PR code or candidate tests execute.

The normal result is `sensei.autofix-preview/1`. Exit zero means
`ready` or `preview_ready`. On exit two inspect the state and reason.

| State | Next action |
| --- | --- |
| `disputed` | The original check already passes. Reassess the finding. No implementation was requested. |
| `needs_planning` | Clarify behavior or scope with the maintainer. A broader planning tool is optional. |
| `unverified` | Inspect failed or inconclusive evidence. Do not publish. |
| `refused` | Check the subject, controls and output location. |
| `held` | Preserve evidence and reconcile the original operation. Do not start a substitute. |

An `autofix_invalid_enrollment` hold means the enrollment is malformed.
Check for duplicate, missing or unexpected fields and incorrect value types.
A relative path returns `autofix_invalid_enrollment_path`. Both the local
copy of the policy and the live default-branch policy must match the enrolled
digest. A mismatch returns `autofix_policy_changed` before parsing. Matching
bytes with invalid UTF-8 or invalid settings return `autofix_policy_parse_failed`.

An `autofix_request_changed` hold identifies different retained request
bytes. An `autofix_intent_changed` hold identifies a phase marker that
does not match the current operation. For `autofix_patch_missing`, recover
the original private evidence before inspection. Never replace a marker,
regenerate a patch or submit another repair to clear a hold.

Repeat the exact command after interruption. Existing intents permit
observation only for their recorded phase. A missing native receipt,
changed subject, stale permission or damaged record blocks further work.
Inspection reopens the exact digest and creates one new private copy.
An existing output is never overwritten. Preview does not change the
checkout, refs, PR, threads, reviews, approvals or checks.

## Enroll the operator

Use two trusted dedicated virtual environments on Linux or macOS. Install
ReviewSensei and its GitHub adapter together. Install CodeSensei separately.
Pin all three wheel digests, launcher bytes and trusted runtime images
before use. The CLI compares installed package files to the pinned wheels.
Keep wheels and environments outside the repository. Use a clean Code
checkout, separate native State, and a dedicated account home for a
qualified operator route. Keep these locations disjoint. Never put a
publisher credential in these locations or in model inputs.

Review starts its installed GitHub adapter with its own isolated Python
interpreter. The adapter invokes the enrolled Code interpreter and launcher
by absolute path. Neither step depends on an activated virtual environment.
Child processes use the system default search path. Code receives only the
enrolled account home when one is configured.

Use one absolute, canonical, owner-only directory per enrolled subject on
a local filesystem with reliable locking and durable sync. Provision the
following from trusted operator data. The [synthetic builder](../tests/qualification/qualify_autofix_preview.py)
shows the full format. Never promote fixture data to a live enrollment.

- `enrollment.json` uses `sensei.autofix-enrollment/1`. Bind the exact
  [scope](../src/review_sensei/autofix/admission.py), Review App identity,
  [Code installation](../src/review_sensei/autofix/installed.py) and
  [grant](../src/review_sensei/autofix/routing.py). Supply absolute
  `review_wheel`, `github_wheel` and their respective
  `review_build_sha256` and `github_build_sha256` values. Each nested
  record requires exactly its declared fields, including `scope.enabled`,
  `scope.mode` and `code.home`. Use a null home for synthetic checks.
- `policy.yml` matches the trusted default-branch policy bytes. Enable
  the [optional role](review-decisions.md#optional-code-routing) in
  `propose` mode. Pin the independent `oracle.json` before work.
- Create a private empty `records/` directory and a unique 32-byte
  random `seal.key`. Use directory mode 0700 and regular file mode 0400.
  Protect all markers, keys, native receipts and private exports from
  public logs, artifacts, candidate processes and PR-controlled writes.
- A synthetic profile pins `github-fixture.json` by `fixture_sha256` and
  uses a dedicated inert Code profile with no account home. A separately
  approved `operator` enrollment has a null fixture digest. Only the
  GitHub reader uses `REVIEWSENSEI_AUTOFIX_READ_TOKEN` for current reads.
  Code receives a minimal environment and its own enrolled account.
  Never substitute an ambient GitHub or model token.

Disable new work through trusted policy and withdraw the grant. Retain the
original build, State and enrollment for the operator's full recovery and
audit period. Restrict access and remove private copies under the repository's
retention policy only after reconciling effects. Recreating a directory or
rotating its key cannot prove an earlier submission never happened.

## Reproduce the synthetic check

From a trusted Review source tree, use an isolated Review interpreter
and the pinned Code test fixtures from the compatible source build.
The helper copies only the three hash-checked inputs to a private temporary
directory. It creates disposable Git history and uses a counted inert
provider. No GitHub or provider credentials are needed.

```sh
"$REVIEW_ENV/bin/python" -IB tests/qualification/qualify_autofix_preview.py \
  --review-wheel "$REVIEW_WHEEL" --github-wheel "$GITHUB_WHEEL" \
  --code-cli "$CODE_ENV/bin/code-sensei" --code-wheel "$CODE_WHEEL" \
  --code-fixtures "$CODE_SOURCE/tests/fixtures/autofix"
```

The two JSON rows report build hashes, version, head, before and after,
replay and counted fixture submissions. Expect one for the repair and
zero for the dispute. Synthetic data cannot establish account availability,
live model identity, actual billing, public distribution or a live PR result.
