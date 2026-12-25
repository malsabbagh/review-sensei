# Delivery Integrity Assessment (#864)

ReviewSensei provides a deterministic, read-only, offline delivery-integrity
assessment that compares an explicit `IntegrityInput/v1` contract against an
exact base/head-pinned Git diff-tree inventory, untrusted claims, and
independently verified receipts.

## Public Schemas

All four schemas are closed Draft 2020-12 JSON Schemas shipped under
`src/review_sensei/schemas/`:

| Schema file | Schema constant | Purpose |
| --- | --- | --- |
| `diff-tree-inventory-1.0.schema.json` | `sensei.review.diff-tree-inventory/1.0` | Exact base/merge-base/head/tree-pinned Git diff-tree inventory (`A/M/D/R/C/T`, mode/type/content flags, optional uncommitted files) |
| `integrity-input-1.0.schema.json` | `sensei.review.integrity-input/1.0` | Explicit contract with subject, requirements, non-goals, scope allowlist, change kinds, mode/type flags, mandatory checks, allowed effects, and optional `method_pin` |
| `delivery-assessment-1.0.schema.json` | `sensei.review.delivery-assessment/1.0` | Closed assessment separating native ReviewSensei review from CI/QA/P-Stack receipts, requirements, claims, mandatory checks, scope, findings, verdict, `approval_eligible`, and `limitations` |
| `stage-receipt-1.0.schema.json` | `sensei.review.stage-receipt/1.0` | Common stage provenance receipt (`calls`, `usage`, `cost`, digests, sanitizer summary, route, method pin, status, limitations) |

## Diff-Tree Semantics

`build_git_diff_tree_inventory` executes read-only `git` commands:

- `git rev-parse --verify <ref>^{commit}` for `base_sha` and `head_sha`
- `git merge-base <base> <head>` for `merge_base_sha`
- `git rev-parse --verify <head>^{tree}` for `head_tree_sha`
- `git diff-tree -r --no-commit-id --raw -z -M -C --full-index <base> <head>`
  to capture `A`, `M`, `D`, `R<score>`, `C<score>`, and `T` entries with exact
  modes, object IDs, and validated repository-relative POSIX paths
- `git diff --binary <base> <head>` for exact `diff_sha256`
- Optional `git status --porcelain=v1 -z -uall` when
  `include_working_tree=True` to record staged, unstaged, and untracked files

For renames (`R`) and copies (`C`), **both** `old_path` and `new_path` are
checked against `allowed_paths` and `non_goals`. Mode-only changes (`100644 ->
100755`) and type changes are blocked unless explicitly permitted by
`allow_mode_changes` or `allow_type_changes`.

## Receipt Binding Rules

Every receipt is verified against the exact candidate subject. Stale, swapped,
mismatched, or skipped receipts can never produce `supported`:

- **Native CI receipts:** require `status == "completed"` and exact `head_sha`
  (plus `base_sha` and `repository` when present). `success` -> `supported`;
  `skipped`/`cancelled`/`neutral`/`stale` -> `missing`;
  `failure`/`timed_out`/`action_required` or subject mismatch ->
  `contradicted`; pending/unreadable -> `unknown`.
- **QA `verify-export` receipts (`sensei.qa/2.0`):** require
  `evidence_integrity == "passed"`, `execution_status == "completed"`,
  `lineage_verified is True`, `lineage_status == "verified"`,
  `artifact_match is True`, `verdict == "passed"`, and an authenticated
  `sensei.code.build-receipt/1.0` binding exact `commit`, `base_commit`,
  `tree`, `diff_sha256`, and `output_sha256`. Missing build-receipt binding
  yields `unknown` (`hold`). Optional `sensei.qa.report/2.0` supplies per-criterion
  verification.
- **Native ReviewSensei receipts (`sensei.review/1.0`):** kept explicitly
  distinct from CI receipts. Approval eligibility (`approval_eligible: true`)
  requires `verdict == "supported"`, zero blocking findings, and a verified
  native ReviewSensei receipt with `coverage_complete: true` and
  `verdict: "approved"`. Green CI alone cannot pass.
- **Passive P-Stack `prove-it-works` receipts:** optional supplemental review
  evidence (`role: "review"`, method pin, exact `head_sha`/`diff_sha256`,
  `exit_code: 0`, `observed: true`). Never confers standalone approval
  authority.

## CLI Usage

```bash
review-sensei assess-delivery \
  --repo /path/to/repo \
  --base <base_sha> \
  --head <head_sha> \
  --contract contract.json \
  --claims claims.json \
  --ci-receipt ci-unit.json \
  --qa-export qa-export.json \
  --qa-report qa-report.json \
  --build-receipt build-receipt.json \
  --review-receipt review-result.json \
  --pstack-receipt pstack.json \
  --include-working-tree \
  --receipt-output stage-receipt.json \
  --format json
```

Exit codes:

- `0` — `supported` and `approval_eligible: true`
- `1` — `changes_requested` (`missing`, `contradicted`, or `out_of_scope`)
- `2` — `hold` (`unknown` / missing native review) or invalid input / replay mismatch

## Hosted v6 Seam

`review_sensei_github.v6_delivery_integrity.V6DeliveryIntegrityCoordinator`
binds `(repository, pr_number, head_sha, assessment_sha256)` for keyed
idempotent publication. Exact replay returns the existing `(review_id,
check_run_id)` with `calls: 0` and `duplicate_publications: 0`. When no
delivery contract is supplied, default v6 reviews are completely unchanged.

> **Durability boundary:** `V6DeliveryIntegrityCoordinator`'s in-memory cache is
> a single-process reference seam only (not durable across process restarts or
> concurrent workers). Production callers **must** supply durable ledger
> reconciliation and writer fencing before enabling automated writes.

## Cross-Repository Coordination

This contract is aligned with Manager #120 (contract issuance), Code #135
(`sensei.code.build-receipt/1.0`), and QA #62 (`sensei.qa/2.0` and
`sensei.qa.report/2.0`). ReviewSensei performs zero calls into Code or QA
execution code.

## Honest Limitations

> **Authentication prerequisite:** `approval_eligible: true` is contingent on
> out-of-band authentication of caller-supplied `review_receipt`, `qa_export`,
> `build_receipt`, and `ci_receipt` inputs (consistent with ADR 0152).
> Caller-supplied inventories without Git recomputation are not Git-reverified.

Delivery-integrity assessment verifies declared contract scope, exact Git
diff-tree transitions, explicit claim consistency, and exact-subject receipt
bindings. It cannot claim total detection of semantic defects, undeclared
requirements, or unobserved external effects. When `--include-working-tree` is
omitted, uncommitted working-tree files are not observed, and that gap is
recorded explicitly in `limitations`.

See [ADR 0166](adr/0166-delivery-integrity-assessment.md).
