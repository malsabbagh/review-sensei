# Rendered document context admission

Issue [244](https://github.com/malsabbagh/review-sensei/issues/244), lane E.
`whole-supplemental-rendered-v1` measures the complete provider frame through the
shared service formatter, including scope instructions and the reserved
structural correction. Shared document serialization is coordinator-owned;
`shared-review-documents-v1` preserves every lens association while emitting
identical content and SHA once. A single-lens payload keeps its existing shape.

Only whole supplemental document payloads may be omitted. Explicit/pinned
requirements and contexts without selection provenance remain mandatory in all
active lenses. Instructions, learnings, categories, source context and atomic
evidence remain unchanged. Selection ranks against the actual batch paths and
uses exact UTF-8 rendered bytes, including JSON escaping. Existing qualified
provider capacity uses the configured adapter output-token reserve; unqualified
input uses the configured prompt target, at least 262,144 bytes. Omitting a whole document never grows the
rendered frame, so the fewest lowest-ranked omissions that fit are found by
bisection: at most 9 formatter probes fit the existing
64-unique-document envelope, with original-deadline checks before ranking and
between probes. Expiry is a deadline refusal, not a capacity diagnosis.

The host reserves 2,048 summary bytes for precise pending-work text. A provider
response that would exceed the final summary bound remains pending as a whole;
provider prose is never clipped. Admission diagnostics take no summary or
response budget, so the call cap does not depend on summary space. The CLI
writes them to stderr as one `review-sensei: context-admission` JSON line per
run, from `ReviewRun.context_admission`. The record holds original report
digests/counts/reasons and, per accepted batch, a separate executed selection
digest, selected/mandatory/omitted counts and rendered bytes. It contains no
raw documents and excludes planner probes. The published summary keeps only a
fixed-size `Document context admission sha256:` line over that record, so the
result digest still changes when the executed selection does.

An actual accepted batch with complete changed-file coverage can produce a
publishable partial review when document selection is incomplete. That result
cannot replace the completed baseline, overwrite cache authority, close omitted
prior findings, or authorize incremental reuse. The existing authenticated
checkpoint and COMMENT publication carry the partial status and coverage, not
the admission record. Human findings
retain their inventory, and resolving them leaves the durable `review-partial`
automatic-approval blocker. No public schema extension is required.

The exact PR231 fixture reads only the pinned diff at
`bf408b0c070e7404fefcf50eebc104346228662b` and trusted base documents at
`70305207647c22595660e5ebb9e4a33991489ffe`. Its inventory is 73 discovered,
64 selected, nine file-budget omissions, digest
`bd9745c91e42f4edc5e19b3d8101bc6bfa33b4146e3843211b1b5c7fd2fc548f`.
The pinned `docs/architecture.md` alone is 61,136 UTF-8 bytes, digest
`c97cc4c95234b3e4a024714528b306e560c0a8c176060f3f4ddfc62746f4c038`.
It remains a genuine zero-call mandatory refusal under the unqualified cap.
Optional selection and lossless deduplication cannot remove that obligation.
The packaged architecture category now keeps that long guide supplemental.
`docs/architecture/mandatory-rules.md` copies the governing rules verbatim from
`docs/architecture.md`. The packaged category reaches it only through the
`docs/architecture/` directory source, so it is supplemental like the guide,
the rest of `docs/architecture/`, and `docs/adr/`. Admission may trim it when
the diff needs the room; a direct single-file source would pin it, and at
about 37 KB a pinned copy leaves a real review frame no room for evidence.
`tests/test_pr253_context_policy.py` proves that this file, unchanged and
pinned, plus a one-file complete diff, admits through a library-configured
49,152-byte complete-frame target, including the reserved structural correction.
That target is a test fixture below the 262,144-byte default. A frame of
exactly 49,152 bytes admits. One byte over that ceiling raises
`PromptContextOverflow` and the unified review path makes zero provider calls.
The test uses that reduced fixture. It does not show that a frame which still
carries the full supplemental guide (about 65,740 bytes when the guide itself
was mandatory) now fits.
A separately labeled synthetic qualified adapter admits the exact diff in one
179,949-byte request with complete changed-file coverage and partial context
status. This fixture does not qualify any Ollama or GLM model. The generated
73/64/9 fixture with a fitting mandatory core separately exercises partial
checkpoint, restart, COMMENT/readback, cited human resolution and NOAPPROVE.

Normal authenticated work-receipt restart revalidates source and policy identity
and retains original counters/elapsed time. Exhausted-deadline cached
continuation is not qualified here: C owns activation and restore ordering, and
its reviewed integration remains required. Common partition authentication,
aggregate multi-call decision authority, installed-runtime rollout and actual
PR231 provider assessment also remain separate obligations.

## V6 lens-targeted architectural rules (#270)

To enforce governing architectural rules deterministically within the request
frame without pinning the ~42 KB `docs/architecture/mandatory-rules.md`
extract, ReviewSensei `v6` pairs compact concern-scoped rule files under
[`docs/architecture/rules/`](architecture/rules/README.md) with trusted
repository category/stage configuration under `.reviewsensei/categories/` and
`.reviewsensei/stages/`:

- Each lens (`correctness`, `security`, `architecture`, `maintainability`,
  `tests`, and path-scoped `hosting-recovery`) pins only its compact curated
  rule document(s) with `"required": true`, carrying exact `source_sha256`
  provenance and failing closed (`ContextLoadError` / `PromptContextOverflow`)
  when missing or oversized.
- Shared documents (such as `core-boundaries-and-contracts.md` across
  `correctness`, `architecture`, and `maintainability`) are serialized once per
  prompt through `shared-review-documents-v1`.
- Packaged defaults (`src/review_sensei/default_categories/*.json`) remain
  optional/supplemental for third-party repositories that do not contain
  `docs/architecture/rules/`.
- Full `docs/architecture.md` and `docs/adr/**/*.md` remain relevance-ranked
  supplemental context under `architecture` (while `.reviewsensei/categories/03-architecture.json`
  excludes `mandatory-rules.md` and `rules/**` from the supplemental directory
  glob so the monolithic extract is not re-admitted alongside the curated rules).

