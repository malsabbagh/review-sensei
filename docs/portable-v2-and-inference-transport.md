# Portable Candidate v2 Diff Correspondence and Narrow `InferenceTransport` Evaluation (#683)

This document records the additive `sensei.candidate/2.0` binding, portable
diff-correspondence proof, and narrow `InferenceTransport` extraction
evaluation for [Review #683](https://github.com/malsabbagh/review-sensei/issues/683).

Existing `sensei.candidate/1.0`, `review-correspondence/2`, and all archived v1
records and validators remain untouched and verifiable.

## 1. Shared Canonical `sensei.candidate/2.0` Contract

All digests use lowercase 64-hex SHA-256 over canonical UTF-8 JSON:

```python
json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

Runtime validators (not yet registered packaged JSON schema files under
`src/review_sensei/schemas/`) implemented in
[`src/review_sensei/portable_v2.py`](../src/review_sensei/portable_v2.py):

1. **`SourceSubject` (`sensei.source-subject/2.0`)**: closed keys `schema`,
   `repository_id` (logical repository slug or URI; local filesystem paths,
   drive letters, `file://`, whitespace, and embedded credentials are rejected),
   `base_commit`, `merge_base_commit`, `commit`, `tree`, `diff_sha256`,
   `dirty` (must be strict boolean `false`), and `untracked_sha256`.
   Workspace paths never appear in `SourceSubject`.
2. **`VerificationContract` (`sensei.verification-contract/2.0`)**: closed keys
   `schema`, `policy_sha256`, `suite_id`, `oracle_sha256`, `fixture_sha256`,
   and `required_roles` (sorted, non-empty, unique subset of
   `["code", "manager", "qa", "review"]`).
3. **`ExecutionBinding` (`sensei.execution-binding/2.0`)**: closed keys `schema`,
   `component` (`"manager" | "code" | "qa" | "review"`), `execution_id`,
   `workspace_digest` (64-hex digest of workspace path/identity),
   `environment_sha256`, `tool_version`, and `generation_profile`.
4. **`sensei.candidate/2.0` envelope**: closed keys `schema`,
   `source_subject`, `source_subject_sha256`, `verification_contract`,
   `verification_contract_sha256`, `portable_identity_sha256`
   (`sha256(canonical_json({"source_subject_sha256": ..., "verification_contract_sha256": ...}))`),
   `execution_binding`, `execution_binding_sha256`, and
   `v1_projection_sha256` (64-hex digest of an archived `sensei.candidate/1.0`
   record, or `null`).

Global invariants enforced on every output:

- `delivery_authorized: false`
- `publication: null`
- `fabricated_passes: 0`
- Zero peer package imports
- Zero secrets or local user paths in committed files

## 2. Portable Diff-Correspondence Proof

`compare_portable_v2_correspondence(...)` generalizes `#733` / `#775`:

- Validates both local and hosted `sensei.candidate/2.0` envelopes, requiring
  `execution_binding.component == "review"`, identical
  `verification_contract_sha256`, and matching immutable source fields
  (`repository_id`, `base_commit`, `merge_base_commit`, `commit`, `tree`,
  `dirty == false`, `untracked_sha256`).
- Supports two workspaces sharing one `portable_identity_sha256` with distinct
  `workspace_digest`, `execution_id`, `environment_sha256`, `tool_version`, and
  `generation_profile` via `verify_shared_portable_identity(...)`.
- Reconciles both the local Git diff and the reconstructed hosted diff (with or
  without Git mode/index headers, and in any file order) against immutable Git
  objects using a bounded read-only Git invocation against a **trusted**
  mirror/checkout (at most 32 changed paths, 1 MiB per artifact or blob, and
  8 MiB total changed blob bytes), retaining both original diff digests and both
  generation profiles.
- Rejects missing, extra, duplicate, ambiguous, binary, renamed, or
  mode-changed entries; mismatched subjects or contracts; dirty subjects;
  local-path `repository_id` values; and mismatched local or hosted coverage
  inventories.
- Archived v1 records (such as
  `tests/fixtures/review-correspondence/v1/candidate.json`) remain unmodified and
  continue to verify via `qualify_review_correspondence.compare(...)`.

## 3. Narrow `InferenceTransport` Evaluation and Deferral Decision

[`src/review_sensei/inference_transport_eval.py`](../src/review_sensei/inference_transport_eval.py)
evaluates a minimal single-call passive `InferenceTransport` boundary:

- **Single attempt only (`invoke_once`)**: zero automatic retries, zero silent
  fallbacks, zero new delivery/publication authority.
- **Unknown usage stays `null`**: missing token counts and `cost_usd` are never
  estimated or derived.
- **Actual model identity preserved**: `actual_model` retains the provider's
  observed model identifier separately from `requested_model`.
- **Safe interruption handling**: `Exception` subclasses become
  `status: "interrupted"` with `effect_certainty: "unknown"`, unknown usage, and
  fixed diagnostic codes without leaking exception messages or paths.
  `BaseException` subclasses (`KeyboardInterrupt`, `SystemExit`,
  `asyncio.CancelledError`) propagate unmodified.
- **Adapter dispatch and certainty**: `ReviewProviderTransportAdapter`
  dispatches exclusively through `request_packing.pack_primary` and
  `request_packing.complete_primary` (preserving `request_packing.py` as the
  sole provider dispatch site; `request_packing.dispatch` claims each
  `PlannedRequest` exactly once with no retries). In this evaluation harness,
  `attempts: 1` records one call through `complete_primary` (it cannot observe
  internal retries inside an opaque provider), and
  `effect_certainty: "confirmed"` means the adapter observed a returned
  `ProviderResponse`, not independent provider-side completion verification.
  Exception-based interruptions conservatively report `interruption_stage:
  "in_flight"` and `effect_certainty: "unknown"`.
- **Shared fixture categories**: `positive`, `negative`, and `interruption`
  descriptors tested in
  [`tests/test_inference_transport_eval.py`](../tests/test_inference_transport_eval.py).

### Extraction Gate Decision: **Deferred**

Extraction into a shared cross-repository package is **deferred** because
two-consumer equivalence is not yet proven:

- **Review (`review-sensei`)**: `ReviewProviderTransportAdapter` adapts the
  existing `ReviewProvider` contract and passes all `positive`, `negative`, and
  `interruption` evaluation fixtures.
- **Manager (`manager-sensei`)**: invokes peer CLIs via an `asyncio` subprocess
  transport (`manager_sensei/native.py`) rather than a direct Python HTTP
  inference transport; no matching `InferenceTransport` consumer exists.
- **Code (`code-sensei`)**: not present or evaluated in this repository's
  workspace, so cross-consumer runtime equivalence cannot be claimed here.

The following responsibilities stay inside ReviewSensei regardless of any future
transport extraction:

- batching
- provider policy
- findings
- PR writer fencing
- coordinator
- ledger recovery
