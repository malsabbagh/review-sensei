# ADR 0165: Local fail-closed sanitization for model-bound payloads

Status: Proposed  
Date: 2026-12-25  
Related issue: [#866](https://github.com/malsabbagh/review-sensei/issues/866)

## Context

ReviewSensei sends diffs, reviewer instructions, repository learnings,
supplemental lens documents, newly fetched evidence excerpts, candidate finding
summaries, human replies, and autofix behavior text across multiple model-facing
surfaces (primary review, Decision passes, evidence follow-up verification,
targeted reassessment, mention conversations, retries/repairs, Autofix
requests, and hosted v6 runners).

Before this change, prompts and structured Decision packets reached provider
adapters directly after budget admission without a uniform, local, fail-closed
sanitization pass. Operator secrets or personal data present in reviewed diffs,
comments, or supplemental context could therefore be transmitted verbatim to an
external model provider or retained in request caches.

## Decision

1. **Pure-stdlib local sanitize-and-continue (`review_sensei.sanitization`)**
   - Every model-bound payload passes through a local, offline sanitizer before
     wire encoding, cache-key derivation, and transport dispatch.
   - Zero new runtime dependencies are introduced.
   - Sensitive values are replaced with consistent, compact, opaque task-scoped
     placeholders (for example `<RS_KEY_001>`, `<RS_TOKEN_001>`,
     `<RS_EMAIL_001>`, `<RS_FIELD_001>`). Placeholder-to-original mappings live
     strictly in memory inside `SanitizationSession` and are never serialized
     into model payloads, logs, `RunOutcome`, decision receipts, or exported
     stage receipts.
   - When a sensitive field or block cannot be safely isolated (structured JSON
     fields whose keys match credential/secret/PII names, sensitive key-value
     lines, or PEM private key blocks), the entire field value or block is
     replaced (`outcome = "field_replaced"`). Inside unified diffs, PEM blocks
     preserve exact line count and leading `+`, `-`, or ` ` diff prefixes so
     hunk anchors never shift.
   - Clean inputs remain byte-identical so existing clean-path digests and
     admission proofs are preserved.

2. **Fail-closed chokepoint enforcement (`request_packing`, `evaluation`, `autofix`)**
   - `request_packing.py` enforces `sanitize_primary_request` in
     `encode_primary`, `pack_primary`, `complete_primary`, `dispatch_primary`,
     `verify_primary`, and `@primary_adapter`, and `sanitize_decision_request`
     in `encode_decision`, `pack_decision`, `dispatch_decision`, and
     `@decision_adapter`.
   - `evaluation._MeasuredProvider.complete` enforces
     `sanitize_primary_request` before forwarding to its wrapped provider.
   - `autofix.admission.Admission.request` applies `sanitize_autofix_context`
     to free-text provider-bound fields while preserving immutable local
     identities (`repository`, `head_sha`, `base_sha`, `diff_sha256`,
     `policy_sha256`, `finding_id`, `oracle_sha256`, etc.).
   - If sanitization raises or cannot preserve required byte bounds,
     execution fails closed with `SanitizationUnavailableError` (direct
     adapter callers), `RequestHeld("sanitization_unavailable")` (orchestrated
     primary callers), or `DecisionUnavailable(DecisionReason.UNKNOWN, ...)`
     (Decision callers). Raw unsanitized text is never transmitted as a
     fallback.

3. **Task-scoped consistency & separate original vs sanitized provenance**
   - `service.ReviewService.run`, `human_assessment.HumanAssessmentService.reply`,
     `conversation.ConversationService.reply`, and hosted v6 runners
     (`v6_pilot_runner`, `v6_reply_reassessment`,
     `v6_prior_finding_verification`, `v6_finding_equivalence`,
     `v6_deferred_decision`) open `sanitization_scope(task_id=..., surface=...)`
     so repeated values share identical placeholders across batches, stages,
     and retries inside a task while distinct tasks do not share mappings.
   - Decision responses returned by `dispatch_decision` are validated against
     the exact transmitted `sanitized_request` and rebound to the caller's
     original `request.digest()` only after validation succeeds.
   - Non-sensitive `SanitizationProvenance` records separate
     `original_context_sha256` and `sanitized_context_sha256` alongside
     `sanitizer_version`, `policy_id`, `surface`, `outcome`,
     `categories_detected`, replacement counts, and a static
     `limitations_notice`.

4. **Allowlisted stage projection & common stage receipt contract**
   - `project_stage_input` strips any field outside an explicit
     `allowed_fields` allowlist and sanitizes projected values before computing
     the canonical `request_digest`.
   - `build_stage_receipt` emits closed `sensei.review.stage-receipt/1.0`
     records with `"unknown"` / `None` for unavailable route, usage, or cost
     data and zero raw transcripts, prompts, or sensitive values.

5. **Daybreak coordination hook**
   - `LocalTextSanitizer` and `sanitization_scope(..., sanitizer=..., extra_sanitizers=...)`
     allow an outer host/Daybreak sanitizer to compose with the built-in local
     sanitizer via `contextvars` without any inner scope bypassing an outer
     restriction.

## Consequences and Limitations

- **Benefits:** Uniform offline protection across all model-bound paths,
  consistent task-scoped pseudonymization, preserved unified-diff anchors and
  local identity digests, and fail-closed behavior with explicit non-sensitive
  provenance.
- **Limitations:** Detection relies on conservative local heuristics to avoid
  damaging code identifiers, Git SHAs, SHA-256 digests, UUIDs, RFC-3339
  timestamps, version strings, loopback addresses, decorators, `@mentions`, and
  SCP git URLs. Novel secret formats, encoded or fragmented payloads, and
  free-form personal identifiers can produce false negatives, and structured
  text resembling sensitive patterns can produce false positives. This does not
  claim perfect secret or PII detection.
- **Future qualification candidates:** Dedicated offline scanners such as
  Microsoft Presidio, `detect-secrets`, or Gitleaks may be evaluated in the
  future behind the `LocalTextSanitizer` protocol once dependency, packaging,
  performance, and false-positive budgets are independently qualified. See the
  frozen synthetic comparison in
  [`docs/privacy-library-evaluation.md`](../privacy-library-evaluation.md)
  (`evaluation/privacy/corpus.json`, SHA-256:
  `97eb508f3e8583f185bda1fccab9ddcbc16b911999a57b36052e1c1c5e994dc2`).
