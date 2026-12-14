# ADR 0146: Opt-in review by exception for an exact PR head

Status: Proposed. This decision does not activate or qualify any repository.
Date: 2026-12-07
Extends: [ADR 0124: decision providers](archive/0124-review-engine-decision-providers.md) and
[ADR 0144: GitHub-governed recovery](0144-github-governed-recovery.md).

## Context

A primary reviewer can cover the entire diff and still propose a finding for
which the decision provider lacks a caller, test, or other piece of evidence.
Asking a maintainer to check every such claim wastes their time. Treating
uncertainty as approval would instead hide errors. A second opinion is useful
only if we can tell which claim it settled, on which commit, and how.

## Decision

1. **Separate modes and identities.** No `decision.verdict_mode` (or an
   explicit null) means the existing decision behavior, serialized configuration
   and policy digest, not a new default. Explicit `shadow` and `enforce`
   are distinct identities including the effective configuration of the fetch
   limits. Only `shadow` accepts subordinate budget knobs. Operator-selected
   providers, privacy/routing guards and the global review limits still apply.
2. **Isolate shadow work.** Complete and publish the real legacy result before
   running a read-only shadow pass (or replay the frozen result separately).
   Give that pass a fresh, independently bounded call/input/output allowance
   and deadline. Neither proposed clearances nor a timeout, exception or
   exhausted shadow allowance is an input to the real finalizer. No second
   review, check or approval is posted for a shadow result.
3. **Follow evidence, not confidence.** Only a completed decision on a
   blocking or unclassified claim with insufficient evidence or a request for
   further verification can trigger bounded fetching at the exact head. Each
   hop must add a new path, symbol or substantive lines; a changed digest or
   wider context alone does not qualify. Enforce per-finding and whole-review
   limits. Do not replay an ambiguously sent request or mint budget on restart.
4. **A model proposes, a deterministic gate decides.** A fresh blocker can
   be disproven only when the decision says it is contradicted, a single final
   verification explains the contradiction on the relevant execution path,
   the evidence covers the claim's quantifier and cited ranges verify at this
   head. A unique duplicate link keeps the original obligation; omission does
   not close a carried finding. A trusted nonblocking classification can keep
   an optional abstention from blocking, but only with complete primary
   coverage and no other unresolved blocking obligation. Retain the original
   finding and explicitly report the settlement or abstention.
5. **Escalate once.** If a blocker or coverage gap remains, identify the
   finding/scope and concrete human action in the existing summary. Do not
   retry automatically on that head or recommend a continuation without
   authenticated remaining primary batches. A new head gets a fresh review,
   not a waiver of unresolved findings. Use existing v6 intent and read-back
   fencing for GitHub writes. The PR remains the sole durable review ledger;
   store provenance and outcomes, never raw prompts, replies or fetched blobs.
6. **Approval is not merge.** The policy authorizes, at most, a review verdict
   for the current head. External CI and mergeability belong to branch
   protection. No automatic merge, new permissions or external state store.

## Alternatives and consequences

An unconditional retry can repeat an ambiguous provider dispatch, spend more
budget without new information, or return a different answer on the same
evidence. Dropping all optional-looking prose can discard a real blocker.
Requiring a maintainer for every optional abstention keeps unnecessary holds.
Instead, disputed blockers stay visible, and automatically settled obligations
come with auditable evidence. This trades bounded extra evaluation cost for
potentially fewer, more actionable human decisions; it is not proof of accuracy.

See [configuration, defaults and ceilings](../review-decisions.md#review-by-exception-policy)
and [paired evaluation and promotion criteria](../review-decisions-evaluation.md).
Before enforcement, independently audit full diffs from proposed clearances,
agreements to approve and known-clean cases. Installed restart/omission/
stale-head tests and shadow non-interference must pass. Start with one approved
repository and narrow PR class only after quality gates pass; the library
default and all existing repos remain unchanged.
