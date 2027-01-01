# Operator Runbook: Migrations, Manual Callers & Diagnostics

This runbook holds operator-specific procedures separated from the default
read-only-first quickstart in [`docs/installation.md`](installation.md#first-review-on-github):
receipt-gated V6 rollouts, the opt-in `@v6` dev channel, legacy `@v5` manual callers, session-backed
diagnostics, and fast failure triage.

## Migrating from `@v5` or Enrolling Receipt-Gated V6 Callers

- **Standard `@v6-stable` installs** require no enrollment receipt, no `@v5`
  writer fence, and no one-hour drain window. See
  [`docs/installation.md#first-review-on-github`](installation.md#first-review-on-github)
  and [workflow channel references](review-channel-references.md). Only opt
  into the moving `@v6` dev/source-built channel (updated on qualified `main`
  merges) if you specifically need unreleased fixes before the next
  `@v6-stable` promotion, or if you maintain an existing unmigrated bare-`@v6`
  caller.
- **Receipt-gated V6 installs:** If your App-generated caller header
  contains `# ReviewSensei v6 enrollment receipt:`, wait for operator
  verification of the receipt, the `@v5` writer fence, and the full one-hour
  drain after `fenced_at` **before** merging. Do not manually strip or edit
  generated caller headers. Follow the
  [operator rollout procedure](v6-new-install-onboarding.md#rollout-sequence).
- **Manual `@v5` Actions setup (legacy / non-App bootstrap):** Legacy `@v5`
  (`review-sensei-run.yml@v5`) is being sunset; its workflows and runtime have
  been removed from `main`. New repositories should install the
  [ReviewSensei GitHub App](https://github.com/apps/reviewsensei) and use
  `@v6-stable`. For existing unmigrated `@v5` setups, download the pinned
  `@v5` caller directly:

```bash
mkdir -p .github/workflows
curl --fail --location --output .github/workflows/review-sensei-review.yml \
  https://raw.githubusercontent.com/malsabbagh/review-sensei/40b4f52face3402fc3a9cd51387bde7cf53c3951/examples/github-actions/review-sensei-review.yml
```

Note that `review-sensei-run.yml@v5` skips review jobs when
`github.writes: false`. To test `@v5` without automatic PR approvals, set
`github.writes: true` and `github.reviews: advisory` in `.reviewsensei.yml`.

If an approved App installation does not produce a setup PR that fits a complex
V6 repository, see the
[manual V6 caller guidance](installation.md#manual-setup-for-a-complex-v6-caller)
and the [GitHub setup skill](../.agents/skills/github-reviewsensei/references/setup.md)
(pin `review-sensei-v6.yml@v6-stable` for production; use `@v6` only when
explicitly opting into unreleased `main` fixes).

## Interpreting `review-sensei doctor` & `plan` Exit Codes

- **Workstation readiness (default):** `review-sensei doctor --json` checks
  package metadata, packaged stages/categories, provider configuration,
  credential presence (boolean only), and configured directories. It exits `0`
  when local checks pass and requires no session ledger.
- **Session-backed PR automation admission (`--session` / `--ci`):** Passing
  `--session` or `--ci` (or supplying `--session-ledger` /
  `REVIEWSENSEI_SESSION_LEDGER`) evaluates the `automation-admission` check.
  Without a ready session ledger for the repository and pull request, it exits
  `2` with `automation-admission: action`. This is expected on a workstation
  that has not initialized a persistent multi-round session ledger.
- **Offline plan preview:** Use `review-sensei plan --diff pr.patch --json` to
  validate diff parsing, backend selection, stage activation, and budget
  boundaries offline with zero provider calls and zero GitHub writes.

See [`docs/diagnostics.md`](diagnostics.md) for the full diagnostic contract
and persistent local session examples.

## Fast Failure Triage

| Symptom | Root Cause Check | Resolution |
| --- | --- | --- |
| **Green `@v6-stable` (or V6) run, no PR comment** | `github.writes` is `false` (default read-only posture). On `@v5`, writes off skips the review jobs instead. | Inspect **ReviewSensei read-only review** inside the **Actions job summary**, or set `github.writes: true` to publish to the PR. With `github.artifacts: none`, no diagnostic artifact is uploaded. |
| **Job stuck queued** | Self-hosted runner missing one or more required labels (`self-hosted`, `linux`, `x64`, `ollama`). | Bring an online runner matching every label on the analysis job. Already-queued jobs retain their original label request; push or rerun after the runner is online. |
| **Approval withheld on clean-looking diff** | Policy is `advisory` or `blocking`, or `coverage.fully_reviewed` is `false` (`coverage-partial` / `budget-exhausted`), or an unresolved blocking thread/finding remains. | Inspect `review_status`, per-file `coverage`, and current-head PR records. Partial runs retain valid findings but never auto-approve. Follow [`docs/approval-recovery.md`](approval-recovery.md). |
| **HTTP 429 vs. HTTP 403** | `429` (or `403` with `Retry-After`, zero remaining quota, or a secondary-limit message) is GitHub rate throttling; `403 FORBIDDEN` without quota signals is a permission boundary mismatch. | For rate limits on a verified V6 delivery checkpoint, wait until the reported UTC retry timestamp and rerun only the downstream delivery job. For permission denials, compare workflow reader vs. App writer scope against [`docs/installation.md`](installation.md) without broadening fork permissions. |
| **Coordinator admission held (e.g. `v6_lease_unauthorized_tuple`)** | Repository, caller ref, or signed workflow tag does not match operator activation state, or a rollback hold is active. | Ask the App operator to match the installed repository and signed workflow tag to the Actions run. On a receipt-gated install, verify the receipt against `V6_NEW_INSTALL_ONBOARDING.activations`, the `@v5` writer fence, and the one-hour drain. |
| **Authorized `@reviewsensei` mention gets no reply** | `github.mentions` or `github.writes` is disabled, or author/event is outside the caller's routing gate. | Check trusted `.reviewsensei.yml` settings and the [mention handle and command guide](installation.md#canonical-mention-handle-and-caller-upgrades). Do not broaden fork or author permissions to force a reply. |
| **Local command or native npm package not found** | Mismatched Python environment, launcher, or platform package version. | Check `review-sensei --version`, activate the intended virtualenv, or reinstall the exact pinned `@reviewsensei/cli` version for your OS and architecture. See [`docs/installation.md#from-npm-launcher`](installation.md#from-npm-launcher). |

## Ongoing Session & Gate Maintenance

- **Session state upgrades, rollbacks, and in-flight runs:** See
  [`docs/installation.md#session-state-upgrade-rollback-and-in-flight-runs`](installation.md#session-state-upgrade-rollback-and-in-flight-runs).
- **Reconciling obsolete change requests or required checks:** See
  [`docs/installation.md#reconciling-a-prior-gate-state`](installation.md#reconciling-a-prior-gate-state).
- **Retiring legacy repository variables:** See
  [`docs/installation.md#retiring-old-repository-variables`](installation.md#retiring-old-repository-variables).
- **Exact-head approval recovery:** See
  [`docs/approval-recovery.md`](approval-recovery.md).
