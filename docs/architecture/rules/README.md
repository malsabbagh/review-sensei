# Lens-Targeted Architectural Rule References (v6)

This directory contains compact, high-signal architectural rule documents
referenced per review lens and path scope in ReviewSensei `v6` reviews.

## Why this replaces `mandatory-rules.md` pinning

Pinning the 41.9 KB monolithic extract (`docs/architecture/mandatory-rules.md`)
leaves almost no room for pull-request diffs inside the 49,152-byte
unqualified request frame (`LEGACY_ASSESSMENT_PROMPT_BYTES`). Conversely,
keeping all architectural rules purely optional risks silent omission on tight
batches.

Under the `v6` design:

1. **Compact lens-targeted rule files (`docs/architecture/rules/*.md`)** are
   curated by concern and referenced with `"required": true` from repository
   category definitions under `.reviewsensei/categories/` (and wired into
   `.reviewsensei/stages/01-default-review.json`).
2. **Packaged defaults stay safe for third-party repositories.**
   `src/review_sensei/default_categories/*.json` keeps `required: false`
   directory selectors (`docs/architecture`, `docs/adr`, `docs/architecture.md`)
   so repositories without `docs/architecture/rules/` never fail context
   loading.
3. **Full guides and ADRs stay relevance-ranked supplemental context.**
   `docs/architecture.md` (96.6 KB), `docs/architecture/index.md`, and
   `docs/adr/**/*.md` remain supplemental under `03-architecture.json`
   (excluding `mandatory-rules.md` and `rules/**` in `.reviewsensei/categories/`
   so supplemental selection does not re-admit the 42 KB extract or duplicate
   pinned rules).
4. **Exact provenance and fail-closed admission.** Every admitted rule file
   carries repository-relative path and exact `source_sha256` provenance in
   `DocumentSelectionReport` and `{review_context}`. Missing, unreadable,
   symlinked, or oversized required rule files fail closed (`ContextLoadError`
   or `PromptContextOverflow`) with zero provider calls.

## Rule Files and Lens Mapping

| Rule file | Owning lens(es) | Path scope (`applies_to`) |
| --- | --- | --- |
| `core-boundaries-and-contracts.md` | `correctness`, `architecture`, `maintainability` | `**` (deduplicated once via `shared-review-documents-v1`) |
| `security-credentials-and-broker.md` | `security` | `**` |
| `testing-ci-and-release.md` | `tests` | `**` |
| `hosting-ledger-and-recovery.md` | `hosting-recovery` | `src/review_sensei/hosting/**`, `src/review_sensei/{session,baseline,convergence}.py`, `packages/python/review-sensei-github/**`, `deploy/**` |
