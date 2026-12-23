# Layered Verification & Explicit Non-Guarantees

ReviewSensei treats LLM output as untrusted candidate data that must pass
deterministic gates before publication. Passing an outer structural gate never
implies an inner semantic guarantee.

## Verification Layers

| Verification Layer | What ReviewSensei Enforces | Explicit Non-Guarantee (What Remains Yours) |
| --- | --- | --- |
| **1. Schema Contract** | Output conforms to the versioned `review-result.schema.json` contract. | Does not prove a reported defect exists in runtime behavior. |
| **2. Diff & Location Bounds** | Inline comments map strictly to canonical repository paths and line ranges inside the reviewed diff. | Does not guarantee full-repository safety outside touched hunks or omitted files. |
| **3. Candidate Evidence Gate (`ADR 0039`)** | Under `evidence_policy: confirmed`, findings require verifiable snapshot evidence; incomplete verification downgrades `review_status` to `partial`. (`legacy` remains the default and publishes single-pass findings unchanged.) | Multi-model agreement is never treated as formal proof of defect presence or absence. A result without `evidence_policy: confirmed` ran no candidate verification. |
| **4. Coverage & Approval Gate (`ADR 0044`, `ADR 0032`)** | Auto-approval requires `fully_reviewed: true`, matching head SHA, zero unresolved blocking findings or threads, and active promotion gates where applicable. | A clean review approval is a bounded check, not a formal proof that zero bugs or security issues remain. |

## Trust Boundary Architecture

- **Review Engine (Your Runner / Workstation):** Builds bounded prompts,
  enforces schemas and diff bounds, and computes stable finding fingerprints.
  Persists zero raw prompts or raw model responses.
- **Token Broker (GitHub App / Cloudflare):** Issues short-lived,
  capability-scoped GitHub tokens via OIDC. Never receives model API keys or
  inference payloads.
- **Inference Endpoint (Local Ollama or Configured Provider):** Receives only
  the bounded diff, metadata, and approved path-scoped context. With local
  Ollama, review payloads stay on your machine. Remote providers (Ollama Cloud,
  OpenRouter, OpenAI-compatible gateways, or Gemini in the core CLI) are
  explicit opt-in egress; ReviewSensei does not guarantee a remote provider's
  retention, training, residency, or deletion terms.

## Retention Boundaries

| Data | Typical Location | Control |
| --- | --- | --- |
| Validated review results | CLI stdout / `--output`, optional Actions artifact, optional GitHub review | Controlled by `github.artifacts` and repository retention settings. |
| Published PR comments & reviews | GitHub | Controlled by `github.writes` and `github.reviews`. |
| Approved learnings | `.github/review-sensei/learnings/` on the trusted base branch | Maintainer-reviewed draft PRs; versioned in Git. |
| Provider-side copies | Configured model service | Governed by your provider's current terms and policies. |

## Canonical References

- [Security policy & vulnerability reporting](../SECURITY.md)
- [Data handling contract](data-handling.md)
- [GitHub App authentication & broker capabilities](github-app-auth.md)
- [Public contracts (`evidence_policy` & approval blockers)](public-contracts.md)
- [Evaluation harness & promotion evidence](evaluation.md)
- [ADR 0039 — Verify candidate findings before publication](adr/0039-verify-candidate-findings-before-publication.md)
- [ADR 0044 — Bounded large-change coverage and deletion-aware findings](adr/archive/0044-bounded-large-change-coverage-and-deletion-aware-findings.md)
- [ADR 0032 — Blocking finding classification for approvals](adr/archive/0032-blocking-finding-classification-for-approvals.md)
- [Ownership & licensing](ownership-and-licensing.md)
