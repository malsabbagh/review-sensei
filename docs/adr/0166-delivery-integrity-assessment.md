# ADR 0166 — Explicit delivery-integrity assessment

Status: Proposed

Date: 2026-12-25

Decision owner: ReviewSensei maintainers

Tracks [issue #864](https://github.com/malsabbagh/review-sensei/issues/864).

## Context

Line-diff code review alone does not prove that a candidate satisfies its
declared delivery contract. Omitted behaviors, harmless-looking extra files,
benign renames or deletions outside allowed paths, mode-only or type changes,
uncommitted product files, false completion claims, stale or swapped QA/CI
receipts, and skipped mandatory checks can all slip past a diff-only review.
At the same time, green CI checks must never be conflated with native
ReviewSensei review coverage and approval eligibility.

## Decision

Introduce four closed Draft 2020-12 public JSON schemas under
`src/review_sensei/schemas/`:

- `diff-tree-inventory-1.0.schema.json` (`sensei.review.diff-tree-inventory/1.0`)
- `integrity-input-1.0.schema.json` (`sensei.review.integrity-input/1.0`)
- `delivery-assessment-1.0.schema.json` (`sensei.review.delivery-assessment/1.0`)
- `stage-receipt-1.0.schema.json` (`sensei.review.stage-receipt/1.0`)

Implement deterministic, read-only, zero-network, zero-model assessment in
`src/review_sensei/delivery_integrity.py`, expose it via the offline CLI
subcommand `review-sensei assess-delivery`, and provide an opt-in hosted v6
seam in `packages/python/review-sensei-github/src/review_sensei_github/v6_delivery_integrity.py`.

## Scope

1. Exact base/head-pinned Git diff-tree inventory via read-only `git` commands
   covering `A`, `M`, `D`, `R`, `C`, `T` entries, mode/type/content flags,
   exact `diff_sha256`, canonical `inventory_sha256`, and optional uncommitted
   working-tree entries (`git status --porcelain=v1 -z -uall`).
2. Strict scope checking against `allowed_paths`, `allowed_change_kinds`,
   `allow_mode_changes`, `allow_type_changes`, and `non_goals`. Both `old_path`
   and `new_path` are evaluated for renames and copies.
3. Independent exact-subject verification for:
   - Native CI check receipts (`head_sha`, optional `base_sha`/`repository`,
     completed status, conclusion classification).
   - QA `sensei.qa/2.0` verify-export receipts with mandatory
     `sensei.code.build-receipt/1.0` exact subject binding and optional
     `sensei.qa.report/2.0` criterion results.
   - Native ReviewSensei `sensei.review/1.0` review receipts kept explicitly
     distinct from CI checks.
   - Optional passive P-Stack `prove-it-works` receipts (`role: "review"`,
     method pin, exact head/diff, exit code `0`, observed inclusion; never
     grants standalone approval authority).
4. Untrusted claim verification separating `supported`, `missing`,
   `contradicted`, and `unknown` outcomes with evidence-linked findings and
   honest limitation statements.
5. Zero-duplicate exact replay bound to `(repository, pr_number, head_sha,
   assessment_sha256)` and `stage-receipt-1.0`.

Default v6 reviews without a delivery contract remain unchanged, and
`.github/workflows/review-sensei-v6.yml` byte pins (ADR 0109) are untouched.

## Consequences

- Approval eligibility (`approval_eligible: true`) requires `verdict ==
  "supported"`, zero blocking findings, and an independently verified native
  ReviewSensei `sensei.review/1.0` receipt with `coverage_complete: true` and
  `verdict: "approved"`.
- Cross-repository contract alignment coordinates with Manager #120, Code #135,
  and QA #62 through versioned closed schemas rather than shared execution
  helpers or runtime dependencies.
- Honest limitation statements are mandatory on every assessment and stage
  receipt; the engine never claims total defect detection.
- `V6DeliveryIntegrityCoordinator`'s in-memory cache is a single-process
  reference seam only; production hosted callers must add durable ledger
  reconciliation and writer fencing before enabling automated writes.
- Caller-supplied `sensei.review/1.0`, `sensei.qa/2.0`, and
  `sensei.code.build-receipt/1.0` JSON documents must be authenticated out of
  band by the caller (consistent with ADR 0152).

### Hosted replay amendment, 2026-12-26

A completed review can outlive its CI evidence on an unchanged head. The
hosted runner records `delivery_integrity_inputs_sha256` in the existing
checksummed review envelope. The digest covers repository, PR, base, head,
diff-tree inventory, contract, claims, CI, QA and passive P-Stack receipts.
CI rows are sorted for hashing so pagination order has no meaning. The
native review still has its own plan, write receipt and App readback.

Before deciding on a check or approval, the runner discards any observation
used for analysis and reads the inputs again. This includes an opted-in
replay or command. Changed, missing or unreadable evidence withholds the
verdict. This also covers enabling the contract for a pre-existing review
that lacks the digest. The original effect and provider spend stay recorded.
A separate persistence store or a digest parsed from summary prose would
weaken the connection to the authenticated result.

## Alternatives considered

- **Extending `diff-inventory.schema.json` in place:** rejected because
  pre-review text diff inventory intentionally excludes mode/type transitions,
  renames/copies, and uncommitted files, and existing consumers depend on its
  closed v1.0 contract.
- **Treating green CI checks as equivalent to ReviewSensei approval:**
  rejected because CI and ReviewSensei verify distinct obligations.
- **Calling Code or QA execution methods from ReviewSensei:** rejected to
  keep package boundaries strict and assessment pure, read-only, and offline.

## Validation

- Shared synthetic acceptance controls (15 scenarios) in
  `tests/core/test_delivery_integrity.py`.
- Hosted v6 seam tests in `tests/github/test_v6_delivery_integrity.py`.
- Same-head replay, first opt-in, check identity, receipt changes and
  call accounting in `tests/github/test_v6_hosted_delivery_integrity.py`.
- Installed-wheel contract test in
  `tests/dist_safe/test_delivery_integrity_contract.py`.
- Public schema validation, golden/negative fixtures, sdist contract check,
  ruff, mypy, and pytest.

## Rollout and rollback

The feature is opt-in via `review-sensei assess-delivery` and the hosted v6
adapter when a delivery contract is supplied. Withdrawing the opt-in restores
ordinary review behavior and provides no delivery-integrity assurance. Keep
historical receipts. Older runners do not check the new binding.

## Follow-up

Wire automated delivery-contract ingestion from Manager #120 once its signed
producer schema is finalized.
