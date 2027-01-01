# ADR 0174 — Configurable Ollama CLI review and native decisions

- Status: Proposed
- Date: 2026-12-29
- Reviewers: ReviewSensei maintainers
- Related issues: [#931](https://github.com/malsabbagh/review-sensei/issues/931), [#930](https://github.com/malsabbagh/review-sensei/issues/930)
- Supersedes [ADR 0173](0173-pinned-deepseek-categorical-decision.md).

## Context

Operators need to select the Ollama transport and model for primary review
independently of the model and transport for native Decision. The qualification
models represent two roles with distinct response contracts.

## Decision

Register `ollama-cli` for explicit standalone review and for explicitly enabled
native System One Decision. Select models through existing configuration and
supported stage settings. The CLI invokes the selected model through the existing
loopback Ollama daemon. It uses stdin for review prompts and Decision state.
Preflight reads the daemon's installed model inventory and checks CLI-reported
capabilities before the inference command receives any input.
Decision sends ordered `--ask` and `--choice` flags and validates the typed
response against the complete request. Native System One on the direct Cloud
API remains independently selectable. Retire the pinned categorical Decision
adapter and its model revision exception.

## Scope

Standalone discovery and applicable verification use the selected review
adapter. Decision retains its separate enablement, request budget and validation.
Hosted V6 has its existing API routes. Standalone CLI transport selection does
not establish hosted eligibility, deployment, or publication authority.

## Consequences

The CLI route requires an available executable, daemon and compatible installed
model. A remote Decision requires explicit authorization in the Decision role.
Generation leaves the Ollama output token allowance to the daemon. ReviewSensei
continues bounding prompt bytes, response bytes, elapsed time and attempts.
Generative CLI output may lack server-reported model or completion metadata.
Missing observations remain unknown. Standalone JSON reports unqualified
provider completion and withholds a successful review exit. Local checkpoints
retain validated evidence for restart. A route without completion evidence
cannot create publication artifacts. Native Decision requires typed choices,
reported probabilities, matching model identity and reported token counters.

## Alternatives considered

A single model for both roles would prevent independent selection and would
depend on that model supporting both protocols. Parsing generated chat labels
would not provide the native System One response contract.

## Validation

Exercise the installed standalone entry point with counted fake executables and
native HTTP doubles, separate substituted model identities, and clean and
defective synthetic diffs. Check no-call plan and explain, typed response
admission, generative lookalike rejection and restart behavior. Manual live
qualification requires the selected binaries, model capabilities and existing
authorized usage. Publish redacted stage and checkpoint evidence with the PR.

## Rollout and rollback

The new transport is opt-in. Select a previously admitted route to roll back.
Keep historical checkpoints and receipts under their original bindings.

## Follow-up work

Qualify hosted and other CLI transport combinations separately under
[#930](https://github.com/malsabbagh/review-sensei/issues/930).
