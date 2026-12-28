# Diagnostics and plan previews

Complete selected feedback's isolated adapter raises `FeedbackAdmissionError`
with a closed diagnostic and no raw source/token/provider payload. Examples are
`feedback_source_oversized`, `feedback_total_oversized`,
`feedback_source_missing`, `feedback_source_changed`,
`feedback_source_unauthorized`, `feedback_source_association_invalid`,
`feedback_read_budget_exhausted`, `feedback_targets_invalid` and
`feedback_prompt_oversized`, `feedback_selector_invalid` and
`feedback_selector_oversized`. These describe admission or fencing failure, not
resolution or approval. The integrated caller must preserve prior authority and
report the refused assessment separately from chat delivery. See
[human assessment workflows](human-assessment.md) for finite limits and the
current integration boundary; no CLI diagnostic schema is activated by this lane.

`review-sensei doctor` performs bounded offline checks for package metadata,
packaged stages/categories, configured trusted-base paths, provider mode, and
the same JSON loaders used by the review runner. Custom `--stages-dir` values
use the same catalog selection as review: the category catalog stays unset
unless `--categories-dir` is supplied. Stages that declare `category_ids`
therefore require `--categories-dir`. Malformed configuration, empty
directories, and symlinked assets are reported as `action` rather than
silently treated as available. Doctor also records that symbol-aware source
context is an opt-in trusted-base policy that stays disabled by default.
Without a named profile, `doctor` and `plan` resolve the canonical
`.reviewsensei.yml` (or `--config` path) using the same backend/model precedence
as review: explicit flags, `REVIEWSENSEI_PROVIDER` / `REVIEWSENSEI_MODEL`, file,
then packaged defaults. Invalid canonical schema/resource settings are
actionable errors. Retired provider environment variables do not affect this
selection. An explicit `plan --provider-mode` remains a legacy display-only
preview; it does not select the backend for an actual review. Credential
presence is a boolean, never a rendered key. A ready plan is still not proof
of provider execution, approval eligibility, or enforcement of every budget.
It reports the review-convergence policy resolved from `--review-mode` or
`REVIEWSENSEI_REVIEW_MODE` (`merge-focused` by default). Explicit historical
`legacy` configuration reports an actionable migration error before execution.
Supported modes report `enforcement=publication`
because the blocker-admission evaluator now sits in front of GitHub review
events. It never calls a model, mints a broker token, or writes to GitHub.
When `REVIEWSENSEI_REVIEW_SHADOW` is set to an operator mode, doctor reports
an observation-only `review-shadow` check; publication stays on the resolved
review mode. `legacy` is not a valid shadow target.

By default, `review-sensei doctor` checks **local workstation readiness**:
package metadata, packaged assets, provider configuration and credential
presence, configured directories, and optional network probes. It exits `0`
when those checks pass and does not require a session ledger for one-shot
local reviews.

Pass `--session` or `--ci` (or supply `--session-ledger` /
`REVIEWSENSEI_SESSION_LEDGER`) to include session-backed PR automation
admission (`automation-admission`). With `--session` / `--ci` and no ready
session ledger, `doctor` reports `status=action` and exits `2`. `plan`
includes `session-ledger-required` in `skip_reasons`; its `status=ready`
means it could analyze the diff. A one-shot `review-sensei --diff pr.patch`
runs without a ledger. Hosted v6 runs obtain admission from the per-PR
coordinator; legacy v5 workflows supply `--github-session-ledger`.

For a persistent local review, run the following from a feature branch with
a prepared `pr.patch`. This example writes session state into a disposable
directory; use a persistent directory (and your own repository and PR number) to
keep state across runs.

```bash
ledger=$(mktemp -d)
review-sensei --diff pr.patch --local-session --session-ledger "$ledger" \
  --repository example/project --pull-request 1 \
  --base-sha "$(git rev-parse main)" --head-sha "$(git rev-parse HEAD)"
review-sensei doctor --session-ledger "$ledger" \
  --repository example/project --pull-request 1 --json
```

On the clean first-review fixture, the first command writes the session ledger
and the second reports `automation-admission: pass` and exits `0`. For another
PR or head, read the returned admission reason. The diagnostic commands (`doctor`
and `plan`) only inspect state without mutating the ledger.

Offline runs do not open sockets. Passing `--network` enables read-only probes
that distinguish:

- an unreachable local runner endpoint
- a missing installed model
- inaccessible repository metadata, only when `--repository` is supplied and a
  `GITHUB_TOKEN`/`GH_TOKEN` is already present
- unavailable compatibility evidence, when
  `--compatibility-manifest` or `REVIEWSENSEI_COMPATIBILITY_MANIFEST` is set

Loopback probes use GET `/api/version` and `/api/tags` only. They never POST a
generation request and never mint a broker capability. Non-loopback endpoints
stay `unknown` unless `--allow-data-egress` is also passed. Missing optional
inputs (no repository, no manifest) stay `unknown` and do not fail an otherwise
healthy probe.

`review-sensei plan --diff <path>` validates a supplied diff with the same
bounded `analyze_diff` path used by review. It prints the selected stages,
category ids, budgets, identity fields including `--base-sha`/`--head-sha` when
supplied, the resolved review-convergence policy, skip reasons, and a
zero-call/zero-write operation summary. Without a
diff, the plan is explicitly incomplete. Use `--json` for the versioned
machine-readable contract.

Exit codes:

| Command | Code | Meaning |
| --- | --- | --- |
| `doctor` | `0` | Configured checks passed (offline network is recorded but does not fail the run) |
| `doctor` | `2` | Action required, or a diagnostic validation error |
| `doctor` | `3` | An explicitly requested probe remains unverifiable with current permissions |
| `plan` | `0` | Plan is ready (diff analyzed) |
| `plan` | `2` | Input or validation error |
| `plan` | `3` | Plan is incomplete (no diff supplied) |
| `review` | `0` | The review completed and no required fixes remain |
| `review` | `1` | The review completed with required fixes remaining |
| `review` | `2` | The review could not complete, the input was invalid, or an operator must intervene |
| Any CLI entry point | `130` | Ctrl+C interrupted the command; command-specific cleanup ran before returning |

Cancellation prints `review-sensei: cancelled` on stderr without a traceback
or PyInstaller failure banner. It does not produce a completed review or reset
the durable accounting performed before the interruption.

`review` exits `1` and `2` print one `review-sensei: reason=<token>` line on
stderr; the selected `--format` never changes the exit. Exit `2` includes
`already_published`: a repeated `--local-session` review of an unchanged change
serves its persisted round instead of paying for a second inference call, so it
reports that reason and writes no new document. Hosts and launchers that
select a lane from the historical 0/1 contract pass `--exit-semantics
operational`: it exits `1` only for the failure statuses
(`provider_failed`, `budget_exhausted`, `publication_failed`,
`action_required`) and `0` otherwise, including a completed review with
required fixes.

## Scope request validation

An `invalid_provider_output` log with reason `scope_request_out_of_scope` can
include a `scope_denial` code.

- `reference_out_of_batch` identifies a reference outside the active batch.
  For discovery, `reference` names an exact path in the current diff.
  A changed path listed only in a sibling batch belongs in `required_paths`.
  For reassessment, `reference` remains the assigned finding fingerprint.
- `invalid_required_path` identifies a path that failed repository path validation.
- `required_path_ineligible` identifies a canonical path outside the eligible
  evidence set.

When a targeted repair stops, its `targeted_repair_stopped` log can include
`scope_denials` aligned with `validation_reasons`. A null entry means that
failure has no scope detail. Range denials retain their separate
`scope_request_head_range_out_of_scope` reason. The optional codes contain no
paths, selectors, or provider text.

## A valid session remains paused after a failed analysis

A held reservation can block admission even when `operator_paused` is false.
Cancelled and killed reviews now release their own reservation: `SIGTERM`
unwinds through the same cleanup as `SIGINT`, the owning run may release
its own hold even after the PR head has moved, and an always-run workflow
cleanup step repeats that owner-only release when the Python process
could not. When a runner is lost entirely, the next review heals the
leak at admission: it proves the owner run completed with GitHub Actions
reads, charges one failed attempt to the abandoned head, and reviews the
current head in the same job. A still-running owner is briefly waited
for and then reported as blocked by that run; unclear
evidence stays blocked without mutation.

`@sensei review status` tells the blocked states apart. It composes one
clause per condition, in this order:

- `paused by maintainer, comment @sensei review continue to resume` —
  a maintainer paused the session; pushes and admission self-heal never
  clear it, only an explicit `continue` does.
- `blocked by held reservation, owner run X` — the reservation is
  recorded against run X. The status command has no liveness evidence:
  X may still be running, or it may have finished and leaked the hold,
  in which case admission self-heal on the next review clears it.
- `blocked by a held reservation, owner unknown` — a legacy record
  without OIDC owner metadata holds the reservation. It stays blocked
  until the ADR 0063 legacy proof identifies the origin or an authorized
  maintainer runs `continue`; do not wait for a run that may not exist.

A paused session that also holds a reservation reports both clauses,
pause first. An authorized maintainer can still comment
`@reviewsensei review continue` on that PR to unpause and recover a held
reservation explicitly. The command uses GitHub Actions reads to prove
the originating run has completed, refuses an active owner run, rechecks
ledger ownership and the current PR head, and charges one failed attempt
to the abandoned head. Run a new review only after the command reports
successful recovery; continuation itself performs no inference.

Old records without OIDC owner metadata can recover only when exact-head PR-run
and failed analysis-job metadata uniquely identify the origin, and the record's
generation still matches the attached analysis transaction. Later writes can
move the timestamp, so those legacy records fail closed rather than guessing a
new origin. Missing, changed,
ambiguous or truncated evidence requires investigation. Unrelated CI does not
block recovery; only the exact owner proof and session fences authorize it. The App
installation must accept Actions read and the broker must support the separate
`review_actions` capability. Existing caller workflow permissions stay unchanged. Expiry,
integrity failures and saved publication work keep their existing recovery paths.

Local `review continue` cannot reclaim a held reservation: it reports
`held reservation requires authenticated Actions recovery` and preserves the
hold. A local ledger has no authenticated Actions completion proof. Hosted
recovery applies only to its corresponding hosted session ledger; an abandoned
local process requires investigation rather than a silent unpause or timer unlock.

## GitHub check publication

Check failures report one closed diagnostic. These observations do not establish
why a particular live check is missing, and do not change review approval policy.

| Diagnostic | Observed evidence |
| --- | --- |
| `check_capability_unavailable` | No check token, or a generic capability acquisition failure. |
| `check_access_denied` | An observed HTTP 401 or 403; missing grants are not inferred. |
| `check_temporarily_unavailable` | A typed transient failure, HTTP 429, or HTTP 5xx. |
| `check_publication_failed` | Other, unknown, malformed, lookup, create, or update failure. |
| `check_permission` | Legacy readable code; its cause is unconfirmed. |

New generic failures no longer emit `check_permission`. New review bodies retain
`check_published=false` in their eligibility evidence when check publication is
unconfirmed, with a visible warning. Host stderr and Actions summaries retain
this warning even on replay, when no new review body is written. When the summary
budget is full, the concise warning is retained as review framing within the
existing GitHub body limit. An otherwise eligible review may still be approved.
No new requests, retries, or permission changes are made. Failure evidence retains
only closed operation labels (`capability`, `lookup`, `create`, `update`) and
observed numeric HTTP status, never exception text or response content.
