# Hosted Decision role inspection

[Issue #821](https://github.com/malsabbagh/review-sensei/issues/821) and
[proposed ADR 0157](../adr/0157-hosted-decision-role-isolation.md) cover a
possible future split between two hosted jobs. **Mixed-origin execution
remains held.** The inspector reads only configuration. It neither contacts
a provider nor checks whether any real secret exists.

## Exact offline matrix

All three examples use the GitHub-hosted runner class. The existing local and
same-origin execution rules continue to apply outside this inspection matrix.

| Stage | Profile and model | Exact destination | Required name | Synthetic payload |
| --- | --- | --- | --- | --- |
| Review | `cloud-ollama` / `deepseek-v4.1-flash:cloud` | `https://ollama.com/api/generate` | `OLLAMA_API_KEY` | Bounded review prompt |
| Shared Decision | `cloud-ollama` / `clef` | `https://ollama.com/v1/systemone` | `OLLAMA_API_KEY` | Bounded evidence and choice questions |
| Isolated Decision | `openrouter` / `typesafe/jev-1.13` | `https://openrouter.ai/api/v1/systemone` | `OPENROUTER_API_KEY` | Bounded evidence and choice questions |

The disabled fixture omits the Decision stage entirely. The OpenRouter request
pins upstream `typesafe`, disables fallback, requires parameters, denies data
collection and requests zero data retention. These are request settings.
Availability, pricing, retention and deployment identity remain unverified.
The standalone Gemini adapter and [Decision evaluation](../review-decisions-evaluation.md)
have independent qualification criteria.

## Repeat the inspection

Run from a trusted source checkout with both candidate packages installed in
the active Python environment. Pass a physical policy directory path without
symlinks, junctions or `..` components. The inspector requires a regular file
and rejects any nonempty `REVIEWSENSEI_PROVIDER` or `REVIEWSENSEI_MODEL`,
even when it matches the trusted policy. Unset both for inspection. Ordinary
workflow planning continues to accept its trusted overrides.

Both inspection entrypoints require `--policy-root DIR` followed by
`--policy-sha256 HEX` in that order. They emit JSON by default. Reordered
flags, `--json` or extra arguments print usage to stderr and exit 2 before
policy inspection. The fixture digest covers the exact bytes of
[the synthetic policy](../../tests/fixtures/hosted-roles/isolated/.reviewsensei.yml).

```sh
root=tests/fixtures/hosted-roles/isolated
digest=88c3bc4ca438590ddf1c1679de3e09d73b0bf9cd32662757bae1d42adcda103c
review-sensei-github check-hosted-routes --policy-root "$root" --policy-sha256 "$digest"
python -I -m review_sensei_github.v6_workflow_event check-hosted-routes \
  --policy-root "$root" --policy-sha256 "$digest"
review-sensei-github host-plan --config "$root/.reviewsensei.yml" --json
```

Each command above exits 2. The two inspection commands emit identical JSON
with `status=held` and `v6_isolated_decision_unqualified`. The ordinary
`host-plan` refuses the different origin. A stale digest, conflicting route,
unsupported override or unavailable policy exits 2 with a bounded diagnostic
and no plan. No inspection writes to `GITHUB_OUTPUT` or reads an Actions event.

For the rollback controls substitute the following root directory and policy
digest. Both inspection entrypoints and ordinary `host-plan` exit 0.

| Root under `tests/fixtures/hosted-roles/` | Policy SHA-256 | Inspection diagnostic |
| --- | --- | --- |
| [shared](../../tests/fixtures/hosted-roles/shared/.reviewsensei.yml) | `433d498349fc52aa549e806e279986035c99b92741d87959a7e5386c167804fc` | `v6_same_origin` |
| [disabled](../../tests/fixtures/hosted-roles/disabled/.reviewsensei.yml) | `3b0f84c1505b856a800ebd4630db1951e16c1b983efa9014e7de673281dfac77` | `v6_decision_disabled` |

Every inspection reports separate configuration identities and selected models.
No effort is configured. Observed model, effort and token counts are unknown.
Calls are zero, `live_authorized` is false and `authorized_effects` is empty.

## Local evidence and limits

The local exercise used CPython 3.12.13 and source-built candidate wheels.
The unchanged caller and reusable workflow were inspected at
`52f0fcde93e5bd4e0044f050eb8497aa380e103d`. These hashes identify the local
observations only. No hosted runner, release or provider was exercised.

| Input | SHA-256 |
| --- | --- |
| Caller `review-sensei-review.yml` | `5a998a6413429999db474ef2c390a26ffbe6dc888d8ab93a20a8c081c3cda499` |
| Reusable `review-sensei-v6.yml` | `47a1b480dff2ae967c1cd7e7e99ecdf0429093bab52bb29cc977f376cfdc326d` |
| Core 0.9.6 candidate wheel | `43dbcf44d7ba870793078c6610bb70edff6c6850c72339effc8365c561d776d4` |
| GitHub 0.3.41 candidate wheel | `716b4c3ae4b7d410152b64021ff594128f576b861bc3097b278081ff5e0991c5` |

Run `python -m pytest tests/github/test_v6_hosted_roles.py` in the development
environment for the instrumented adapters and workflow planner. The fixtures
use two distinct sentinels. The Review prompt stays out of the Decision payload.
An uncertain Decision attempt retains its output reservation and does not debit
the Review LLM counter under split accounting. Existing replay and partial-result
rules apply. The assignment checks compare trusted metadata only. They cannot
verify the contents of a real secret or prove job isolation.

## Required before any live trial

Obtain separate approval for the exact caller, reusable workflow and installed
packages, runner images, account, data, model and destination for each stage.
Read policy only from the trusted revision. Reject caller or comment overrides
and confirm both grants before starting Review. Pin each job to its one named
credential and destination, isolate Code and publication, and exclude secrets
from model inputs, PR-controlled processes, diagnostics and saved evidence.

Preserve role-specific configuration and call budgets, attempted usage,
observed identifiers and unknowns across interruptions. Require authenticated
handoffs and independent rollback evidence on those same versions. A Decision
response cannot authorize a write or native approval. A failed required stage
holds the run. Return to the approved shared policy for rollback, or explicitly
select Decision off under separate policy authority.
