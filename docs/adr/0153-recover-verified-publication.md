# ADR 0153: Recover a verified result without repeating inference

Status: Proposed

Date: 2026-12-21

Decision owner: ReviewSensei maintainers

## Context

A GitHub comment write can lose its response while the workflow is recording
the review result. Analysis output and publication are distinct: one batch with
no findings or two of three saved parts cannot demonstrate an approval. Treating
an absence in a listing as proof of non-submission would permit duplicate writes.

## Decision

Retain the normal single-writer lease and its independent resolution checks. A
maintainer's explicit same-head **review remaining** request may continue an
interrupted pre-publication operation only if a complete, attributable original
result is readable or exactly reconstructible without inference. Bind new
result-persistence holds to the final payload, required evidence, operation and
head with a compact digest. It is an integrity witness, not the payload or an
approval. Never rewrite a predecessor record or infer historical model decisions.

Check the proof both before lease admission and against fresh input and ledger
under the successor fence. Persist the verified result under the successor's own
operation with the predecessor's immutable hold fingerprint. Continue through
the standard native publisher and normal checks; earlier receipts for another
operation are not substitutes. Reconciliation of a completed successor requires
the same original scope, exact result, owner lineage and matching native write
intent/receipt. Original charges, holdings, and artifacts remain intact.

## Alternatives and limitations

Blind retries, forced release, editing PR comments, and interpreting a batch as
a verdict lose provenance. Pre-witness multipart fragments can still prove a
complete aggregate (including carried-forward prior findings) when every saved
part matches the rebuilt payload byte-for-byte. Partial old records without an
independent content commitment still hold against zero-inference replay. When a
proved pre-intent `result_persistence` hold cannot be recovered by `review remaining`
(no saved root, manifest, parts, or witness; or changed head, base, policy, or
configuration), an explicit maintainer full rescan or a new head push may
supersede it and start a fresh review while preserving the original hold and
call accounting. Recoverable same-head holds on unchanged scope still require
`review remaining`. This route requires proven zero post-batch charges;
unknown or nonzero charges stay on hold so a copied result cannot be counted as new spend.
A second uncertain persistence
write also holds rather than starting an unbounded series of successor writes.
A source-qualified path is not a deployment or a live operator result.
