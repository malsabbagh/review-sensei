# Local sanitizer selection for the four Sensei CLIs

Date: 2026-12-25. Tracks Review #866, Code #136, Manager #121 and QA #63.

The comparison used only `evaluation/privacy/corpus.json`, a 15-case synthetic
corpus frozen before any detector run. Its SHA-256 is
`97eb508f3e8583f185bda1fccab9ddcbc16b911999a57b36052e1c1c5e994dc2`.
There are 13 marked sensitive values and three clean controls. The corpus has
contacts, payment and network identifiers, names, an address, credentials,
repeated values, mixed text, build output and source-like text. No real account
or repository data was sent to a detector or external endpoint.

| Local candidate | Marked values removed | Clean cases with a hit | Time for 15 cases on this Mac | Runtime fit |
| --- | ---: | ---: | ---: | --- |
| Presidio analyzer 2.2.366 with spaCy `en_core_web_sm` 3.8.0 | 4/13 | 2/3 | 0.45 s after 0.27 s initialization | PII, large NLP dependency; missing credential forms |
| detect-secrets 1.5.0 with default plugins | 3/13 | 3/3 | 0.03 s | Source-secret scanner; many hits in clean prose/code |
| Gitleaks 8.30.1, default `stdin` rules | 1/13 | 0/3 | 4.85 s across 15 processes | Secret scanner binary; little PII coverage |
| In-process `sensei-local-sanitizer/1` | 13/13 | 1/3 | 0.0006 s | No added package; task-scoped opaque labels and field removal |

These numbers are fixture results, not estimates of real-world recall or
precision. The local recognizer was tuned after freezing this corpus, so the
13/13 result is an in-sample check. Unusual names, addresses, identifiers,
languages and credential formats remain possible misses. A public sample email
is conservatively replaced. The recognizer is designed as a reusable interface
that can drop a sensitive field when it cannot isolate a value; it cannot infer
the sensitivity of every arbitrary string. New routes need their own outgoing
payload tests and coverage review.

Presidio's documented installation uses an NLP engine and a downloaded model.
Its email recognizer's suffix helper tried an HTTP refresh in the first run; the
offline rerun set `tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)`.
The combined temporary benchmark environment for Presidio, its anonymizer,
detect-secrets, spaCy and the small model occupied 222 MiB. The Gitleaks
executable occupied 20 MiB. The Gitleaks tarball matched its published SHA-256
`b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5`.
Presidio and Gitleaks are MIT; detect-secrets is Apache-2.0. All can run
locally, but only the selected in-process projection has a built-in task-scoped
label and whole-field removal contract for these CLI paths.

The JSON result in `evaluation/privacy/bench-result.json` contains case IDs and
counts only. The benchmark above evaluates the standalone frozen prototype
(`sensei-local-sanitizer/1`, 13/13 marked values and 1/3 clean hits) against
external local scanners. ReviewSensei's merged production engine is
`review_sensei.sanitization` ([ADR 0165](adr/0165-local-model-bound-sanitization.md),
landed in PR #870), which intentionally omits broad Title-Case person-name,
street-address, and IPv4 heuristics in source diffs to avoid corrupting code
identifiers, prompt headings, and diff anchors. It covers emails, formatted
phone numbers, Luhn-valid payment cards, US SSNs, PEM private key blocks,
cloud/API tokens, JWTs, bearer headers, credential URLs, and quoted or unquoted
sensitive key-value fields across primary review, Decision, evidence follow-up,
reassessment, conversation, Autofix admission, and hosted v6 paths.

Hosts such as Daybreak can compose additional qualified recognizers (including
person-name, address, or IP detectors if acceptable for their domain) behind the
`LocalTextSanitizer` protocol via `sanitization_scope(..., sanitizer=..., extra_sanitizers=...)`
without bypassing built-in redaction. The `review-sensei` and
`review-sensei-github` CLI `main()` entrypoints open a fresh per-invocation
`sanitization_scope` so placeholder maps stay isolated across runs while
preserving inner stage surfaces.

Product boundaries remain explicit: ReviewSensei's primary and Decision
adapters sanitize requests before exact-wire admission (`primary-wire-admission-v1`)
and transport while keeping original source identity and digests local. Manager
has no direct model transport today; its custom proposal-source seam receives a
projected copy. QA runs local checks and projects v2 retained text logs. Code's
native clients and Review Autofix (whose request envelope is sanitized locally
in `autofix/admission.py`) can still read workspace context outside the explicit
stdin prompt, so delegated client remote payloads remain outside ReviewSensei's
HTTP wire boundary and require separate qualification. QA v1 retains its
existing proof-based stdout gate. No production or hosted release is qualified
by this comparison.

References: [Presidio installation](https://presidio.dataprivacystack.org/installation/),
[Presidio project](https://github.com/data-privacy-stack/presidio),
[detect-secrets project](https://github.com/Yelp/detect-secrets),
[Gitleaks project](https://github.com/gitleaks/gitleaks).
