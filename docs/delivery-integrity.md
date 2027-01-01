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

## Hosted v6 Integration

`V6PilotRunConfig` accepts optional, disabled-by-default delivery-integrity
inputs (`delivery_integrity_contract`, `delivery_integrity_repo_path`,
`delivery_integrity_claims`, `delivery_integrity_ci_receipts`,
`delivery_integrity_qa_receipts`, `delivery_integrity_pstack_receipts`, and
`delivery_integrity_include_working_tree`). When `delivery_integrity_contract`
is `None`, default v6 reviews are completely unchanged.

When supplied during a fresh PR review, `V6PilotRunner` runs
`apply_v6_delivery_integrity_to_review` via `RecoveryRequest.post_analysis_transform`
right before `finalize_v6_fresh_analysis_result` and `UnresolvedResultRecord`
persistence:

- Recomputes the exact base/head-pinned Git diff-tree inventory (failing closed
  if `base_sha` or `delivery_integrity_repo_path` is missing or the contract
  repository mismatches).
- Builds a native `sensei.review/1.0` receipt directly from the current run's
  primary `ReviewResult` (explicitly distinct from CI).
- Preserves incomplete primary coverage fail-closed (`hold` / `action_required`,
  never `APPROVED`).
- Appends blocking `delivery_integrity` findings to the published review
  envelope whenever the assessment is `missing`, `contradicted`, `out_of_scope`,
  or `hold`, yielding native `CHANGES_REQUESTED` and a non-passing
  `ReviewSensei` check without overriding any finding.
- Includes the non-sensitive `assessment_sha256` and `stage-receipt/1.0` digest
  in the review summary and `V6PilotRunOutcome.delivery_integrity` when
  `verdict == "supported"` and `approval_eligible is True`.
- Records a digest of the external inputs alongside the saved review. On
  replay the runner checks the current contract, inventory, claims and receipts
  against that digest, then verifies the native review separately. An exact
  replay has no duplicate model call or native review.

### When a replay holds

An unchanged commit can have new evidence. For example, a mandatory check
may now be missing, skipped, or failed. The hosted API reader uses the PR
and Git trees plus independent check runs on that head. ReviewSensei's own
check is excluded. Reordering the independent checks has no effect.

`v6_delivery_integrity_inputs_missing` means the saved review has no usable
input digest. This includes reviews created before opt-in.
`v6_delivery_integrity_inputs_changed` means a saved digest differs from the
current evidence. An unreadable inventory or receipt produces its own
diagnostic. The historical write remains recorded. The run withholds the
current verdict and, with the normal blocking policy and check permissions,
updates the App check to `action_required`.

Inspect the current evidence. After a transient read failure, an exact replay
can reuse the original review. When an input has genuinely changed, use the
normal authorized fresh review procedure to assess the new evidence. The
runner reads the evidence again after posting the review and before deciding
on the check and approval. It does not poll for later CI changes.

The standalone `V6DeliveryIntegrityCoordinator` remains available as an
in-memory single-process reference seam. Cross-worker persistence of externally
authenticated CI/QA receipts across separate checkpoint workspaces remains
deferred to [#867](https://github.com/malsabbagh/review-sensei/issues/867).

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
