# Opt-in review decisions

Issue [#161](https://github.com/malsabbagh/review-sensei/issues/161) adds an
experimental decision pass after aggregate review generation. It is disabled by
default. The same closed-choice contract supports a local model and explicitly selected
remote routes. The tests exercise the wire contracts with synthetic
responses, not live model availability, accuracy, cost or latency.

The review provider generates findings. The decision provider answers bounded
closed-choice questions about concern kind, evidence, supplied duplicate matches
and the next step. A requested verification uses the configured review provider
in size-bounded batches. Original comments, blocking proposals and human
dispositions survive. Model agreement and confidence are not evidence or approval.

## Diagnosing a partial local review

In the CLI JSON result, `decision_pass.unprocessed_reasons` counts **candidates**,
not requests. One rejected decision batch can leave several candidates unprocessed.
`transport_timeout` means the transport reported a timeout; `deadline_exceeded`
means the host observed an expired work allowance, even if bytes arrived.
`refusal` identifies a native System One refusal to a question sent;
`invalid_response` means the reply could not be decoded or validated.
`packet_too_large` means one whole candidate did not fit the decision packet,
not that it happened to be grouped with others. `analysis_incomplete` includes
candidates without exact eligible evidence from the reviewed diff. Neither is an
API refusal or an assessed `insufficient_evidence` answer. `budget_exhausted`
includes not enough remaining bytes, calls or output allowance. Other closed
reasons identify an HTTP or transport failure or unclassified adapter failure.
Rejected wire data, credentials and exception text are not
stored. The candidate, its original blocking status and human review are retained;
diagnostics never retry, switch providers or authorize approval.

The optional counts appear on v1.1 receipts only. Legacy v1.0 receipts, a
decision pass that assessed all candidates and a receipt too close to its size
bound may omit them. An incomplete status, elapsed time, call count or byte
count alone does not establish why a past request failed.

## Configuration

Add a `decision` section to the same trusted `.reviewsensei.yml` consumed by the
library, CLI and hosted runner. Omission or an expanded `decision` mapping with
`enabled: false` disables the pass.
There are no decision environment overrides. An API key variable names a secret;
its value is never interpolated into the document or diagnostics.

```yaml
schema: 1
inference:
  backend: local-ollama
  model: qwen3.5:4b
decision:
  enabled: true
  provider: ollama
  model: qwen3.5:4b
  base_url: http://127.0.0.1:11434/api
```

The model example is an explicitly selected installed model, not a tested small
model recommendation. No automatic pull occurs. Local endpoints use literal
loopback addresses, disable environment proxies, reject cloud model suffixes and
accept no credential. Operators still need to qualify the local server and model:
a loopback URL cannot prove that a separately managed server never proxies work.

```yaml
decision:
  enabled: true
  provider: openrouter
  model: typesafe/jev-1.13
  api_key_env: DECISION_OPENROUTER_API_KEY
  allow_remote: true
  upstream_provider: typesafe
```

This requests the fixed SystemOne endpoint, separately selected upstream, no
fallbacks, required parameters, denied data collection and ZDR. The upstream/model
combination is an unqualified example; an unavailable compliant route fails
without downgrading privacy controls. Unknown configuration fields are rejected.
Requested and returned model revisions are recorded separately.

### Shared review budget

Use `advanced.resources.max_provider_calls` to set the LLM call limit in
new v6 hosted reviews with exact serialized request accounting. The direct
CLI and existing shared-accounting operations retain their combined limit.

```yaml
advanced:
  review_work:
    mode: unified
  resources:
    max_provider_calls: 16
```

Decision defaults to half the review call limit rounded down, with a minimum
of one and a maximum of eight. The default Decision deadline is 7.5 seconds
per allotted Decision call, bounded by the whole-review deadline.

| Configured call limit | Default calls per Decision pass | Default Decision time limit |
| --- | --- | --- |
| 8 (packaged default) | 4 | 30 seconds |
| 16 | 8 | 60 seconds |
| 64 (ceiling) | 8 | 60 seconds |

A trusted repository can add a [hosted primary call reserve](shared-review-work.md#optional-hosted-call-reserve).
The reserve leaves the Decision defaults above and the aggregate input budget
unchanged. An LLM verifier spends primary calls even when a Decision request
triggered it.

Discovery, targeted follow-ups, retries, and any verification that calls the
LLM all draw from the same LLM quota. Actual Decision API requests do not
consume that quota and have no separate review-wide call cap. This applies
even if the Decision API and LLM are served by the same vendor.
`decision.max_calls` and `decision.timeout_ms` still bound each Decision pass.
`decision.max_input_bytes` keeps its 64 KiB (`65536`) default unless configured;
repositories packing 256 KiB unified primary batches with Decision enabled can
set `decision.max_input_bytes` up to `262144` to cover Decision triage plus
verification within the same review budget.
Both routes use the same original review deadline and cumulative byte budgets;
the per-request transport timeout is unchanged. An unverified finding remains
pending when its evidence or LLM verifier cannot be funded.

### Review-by-exception policy

Keep the existing `decision.provider`, `model`, route and credential settings.
Select the verdict policy separately, in the **trusted** decision mapping;
this is not a PR-controlled switch. Setting a mode requires `enabled: true`.

| `decision.verdict_mode` | Effect |
| --- | --- |
| Omit or set to YAML `null` | Legacy review. Identical configuration projection and decision digest; existing ledgers and continuations are not invalidated. No fetch/shadow settings are accepted in this mode. |
| `shadow` | Finalize the real legacy verdict first. Separately evaluate what an exception verdict would have done using its own budget and deadline. No change to real review comments, check or approval. |
| `enforce` | On an eligible PR, apply evidence-backed settlements to the exact head before determining the review verdict. This does not enable automatic merging, bypass branch protection or replace external CI. |

The following limits are **upper bounds, not extra funding**. Lower a bound
to restrict work; zero on any fetch dimension disables work constrained by it.
Changing mode or an active bound changes the policy identity. A continuation
cannot reuse a checkpoint created under a different policy.

| Field under `decision` | Default | Allowed range | Scope |
| --- | ---: | ---: | --- |
| `max_evidence_fetch_rounds` | 2 | 0–3 | Additional evidence rounds per finding |
| `max_evidence_fetch_files` | 4 | 0–6 | Distinct files admitted as evidence per finding across rounds |
| `max_evidence_fetch_bytes` | 24576 | 0–65536 | UTF-8 evidence bytes per finding across rounds |
| `max_total_evidence_fetch_calls` | 8 | 0–32 | Evidence-fetch calls across all findings in this PR review, not per candidate or discovery batch |
| `max_total_evidence_fetch_bytes` | 65536 | 0–262144 | UTF-8 evidence bytes across all findings in the PR review |
| `shadow_max_calls` | 4 | 1–8 | Shadow-only provider calls |
| `shadow_max_input_bytes` | 65536 | 1–262144 | Shadow-only provider input bytes |
| `shadow_max_output_bytes` | 32768 | 1–65536 | Shadow-only provider output bytes |
| `shadow_timeout_ms` | 30000 | 1–120000 | Independent shadow-only deadline in milliseconds |

The file and evidence-byte limits count admitted excerpts, not the raw Git
objects inspected while locating them. The host separately bounds candidate
paths per fetch, blob size, and read time. An empty fetch still uses a call.

The shadow-only budget is also capped by the corresponding configured
`max_calls`, `max_input_bytes`, `max_output_bytes` and `timeout_ms` values.
It does not deduct from, extend or reset a real review's remaining budget.
Use `review-sensei plan --diff <patch> --config <file> --json`,
`review-sensei doctor --config <file> --json` (without a network probe), or
`review-sensei-github host-plan --config <file> --json` to inspect these
settings without inference. The output may contain the name of a credential
environment variable; it never contains its value.

**Initial proof class.** Automatic contradiction clearance is limited to an
exact, anchored Python literal-return claim (`None`, `True`, `False`, or an
integer), on a current-head line in the initial docs/tests-only enforcement
scope. The whole finding must state that single return claim. The pinned
evidence must start at line 1 and show a direct, unconditional return as the
only statement of a top-level, undecorated function. The final verifier must
confirm the same scope. A nearby guard or a high model score cannot disprove
“no caller checks this value”; such claims stay open. The original finding
remains visible even when its obligation is cleared.

Caller search is bounded to the changed-file inventory. The fetcher can also
try explicit imported definitions and conventional test paths outside the
diff when the configured allowlist permits them. It does not scan the whole
repository and cannot prove that a caller or test does not exist.

A skipped or abstained suggestion recorded by *trusted policy* as nonblocking
and requiring no human can avoid
a decision-only hold only if all primary coverage is complete and no fresh or
carried blocker remains. Words like “optional” in a comment do not suffice.

See [the ADR](adr/0146-review-by-exception.md) for authority and recovery
boundaries and [the evaluation gates](review-decisions-evaluation.md)
before any live enablement. A working adapter is not proof that a model
makes better verdicts.

### Other native decision routes

| `decision.provider` | Operation | Model example | Wire contract |
| --- | --- | --- | --- |
| `ollama-cli` | `ollama run` with `--ask`, `--choice` and `--format json` | `clef:cloud` (unqualified on the observed wire) | Standalone on POSIX. A native verdict must report the registered model. Use the separate `cloud-ollama` API route for an independently configured Clef Decision. |
| `cloud-ollama` | `POST https://ollama.com/v1/systemone` | `clef` | Structured `state` and keyed `questions`; returns keyed choice answers. No upstream router. |
| `openrouter` | `POST https://openrouter.ai/api/v1/systemone` | `typesafe/jev-1.13` | System One plus explicit upstream and privacy policy. |
| `openai` | `POST https://api.openai.com/v1/decisions` | `gpt-6-luna` | User `input_json` plus a list of named choice questions; answers and probabilities are lists. No chat, Responses API, or generated-JSON fallback. |

To pair an existing Ollama Cloud reviewer with Clef, **leave `inference`
unchanged** and set only:

```yaml
decision:
  enabled: true
  provider: cloud-ollama
  model: clef
  allow_remote: true
  api_key_env: OLLAMA_API_KEY
```

The direct Ollama Cloud API takes `clef`. The `:cloud` suffix belongs to a
local Ollama daemon forwarding a request, not this route. The existing
`decision.provider: ollama` still means loopback `/api/generate`.

Clef's native choice distributions are rounded on the wire. The direct cloud
adapter normalizes only when every weight is valid at four decimal places or
fewer and the total's drift is within the maximum rounding error for that
number of choices. It still rejects missing labels, invalid values, and larger
deviations. The selected choice and provider confidence are not changed. Other
providers still use the shared strict distribution validation.

For native OpenAI Decisions, set `provider: openai`, `model: gpt-6-luna`,
`allow_remote: true`, and `api_key_env: OPENAI_API_KEY`. The direct routes
send only the bounded state and choice questions. They neither request storage
nor attach tools, URLs, or media for the provider to fetch. Direct-provider
retention and availability are separate operator/account checks; OpenRouter's
ZDR routing flags are not a promise about other services.

Core CLI deployments can explicitly configure hybrid review and decision routing.
A named local-only review profile rejects remote decisions. On the hosted v6
workflow **the single review credential is not shared across providers**. A remote
decision route requires the matching review backend, the provider's HTTPS
origin and the same explicitly named credential. OpenAI Decision accepts
`openai` and the first-party `openai-compatible` route on api.openai.com.
Ollama Cloud and OpenRouter retain their own routes. A different provider, custom origin or
different credential variable is refused rather than silently rerouted. Local
hosted decisions still require the local runner. A hosted Chat gateway
cannot use its dedicated key to enable first-party Decision.

The [hosted role inspection](validation/hosted-decision-roles.md) exercises
one proposed split using synthetic transports. The command reports a hold for
Ollama Cloud Review with OpenRouter Decision. Live use needs a separately
authorized canary and a reviewed change to the workflow.

`plan`, `doctor`, and `host-plan` display the decision settings without inference
or secret values. Installed older runners reject the new configuration; a source
merge does not update a deployed runner.

The core CLI also supports Google's native Decisions API, with independent
selection of a Gemini primary reviewer. [Gemini configuration and wire contract](gemini.md).

## Bounds and conservative outcomes

A request contains at most 16 named questions with at most eight choices each.
These stay below the native question limits for direct Ollama Cloud (64) and
OpenAI (400). Responses are matched by the echoed question name, not array
position. A refused or missing sibling makes that whole batch unresolved.

The pass runs once after complete aggregate analysis, including chunked analysis.
Decision and verification requests share `decision.max_input_bytes`, which
defaults to 65,536 bytes (64 KiB) across the pass. You can configure this
allowance independently of the 256 KiB primary diff and prompt targets.

Zero candidates cause zero decision calls. The host packs whole candidates in the
original order under the 16-question bound. The default request contract is
16 KiB of UTF-8 state; authenticated exact triage can use a larger, bounded
route for a singleton or candidates sharing evidence. The serialized request
must still fit the effective route and remaining input-byte allowances. A group that
cannot fit is split before dispatch. Identical reviewed hunks shared by
multiple candidates in the same file can be sent once, with exact hash
references, while candidates matching the common `missing` list can inherit it
from the top-level state. Unrelated hunks and each candidate's evidence list are
preserved, including missing-evidence caveats. The host measures the next request again
after actual bytes are charged. This does not change the PR-size policy and is
not a provider token-count estimate.

For a line finding, use the exact reviewed hunk anchored on that side. For a
file-level finding, use all reviewed hunks for its one unambiguous file, not an
invented anchor. In hosted v6, the immutable inventory must account for every original hunk.
Where hunks span batches, defer file-level triage until the completed primary
batch records authenticate the full file; never decide from just the first part. Line findings remain scoped to their
anchored hunk. An unanchored line or unavailable diff remains pending. If a
single complete candidate still cannot fit, it remains pending; the host does
not substitute a model summary for the missing joint evidence. Later candidates
can still run. Unprocessed candidates stay visible; in legacy mode the review stays partial.

Decision and verification batches share the original run tracker and deadline.
Legacy verification sends each candidate's full finding and ordered exact evidence,
omitting only duplicate-matching and lifecycle metadata used by triage. Identical
reviewed hunks shared by multiple candidates on the same path can be represented
once, with the exact hash at each candidate's original position. Fetched evidence
remains inline. A candidate can cite only its own supplied hashes (up to eight),
not other candidates' shared evidence.

Core and hosted deferred verification use the same packer. With built-in wire-aware
adapters the actual encoded request body is measured, charged, and bound to the
POST. Existing extension adapters without that interface remain prompt-metered.
If a group does not fit, split between intact candidates without expanding the
budget. An indivisible candidate that cannot fit stays pending. Verification logs
distinguish remaining-budget holds, route size holds, transport errors, invalid JSON,
response shape, candidate identity and invalid evidence hashes. Diagnostic fields
are fixed labels and counts, not source or responses. A valid insufficient-evidence
answer remains an assessment, not a parser error. Verification holds do not change
`unprocessed_reasons`, which counts only candidates without a validated Decision
assessment. Replaying a confirmed held attempt never retries it with this packer.
Unknown decision output retains its reserved byte
allowance. No retry or provider fallback is available. Decision processing is
withheld after partial analysis or an analysis transport retry, because this
first integration does not import unknown output reservations from that analysis.

Optional suggestions are identified separately in the receipt and summary counts;
they are not deleted. A proposed duplicate remains suspected and both findings
remain present. The pass does not coalesce solely on model similarity or treat
omission as a fix. Contradiction, missing context, malformed responses, exhausted
work or a human-review choice leave an unresolved result. Legacy verification checks
candidate IDs and supplied hunk hashes; it does not execute tests or establish
independent behavioral proof. Exception-mode contradiction verification also
requires an explicit scoped, execution-path witness as described above.

The optional `decision_pass` receipt contains bounded choices, model identities,
usage when available, counters and candidate references. It contains no source
packets or raw responses. Its content participates in a separate digest domain;
disabled historical digests are unchanged. If optional presentation does not fit,
the appendix is omitted. If even the receipt cannot fit, original candidates are
returned as partial with an incomplete decision stage observation.

Decision policy participates in cache, continuation and transaction configuration
identity. Enabled analysis does not write the ordinary complete-analysis cache.
Recovery reconstruction binds the same decision policy identity in both review
work modes; changing it cannot reuse an earlier transaction. Matching installed
readers still require qualification before hosted enablement. Historical results
are not rewritten or granted new reuse authority.

## Linking a new finding to an open PR thread

The v6 GitHub runner uses the configured Decision API for cross-push equivalence
when its model differs from the review model. The local example above uses
one model for aggregate triage. To enable cross-push linking with Ollama, set
`decision.model` to a different installed local model. A request identifies the new
finding, the original findings and their existing threads, the exact PR head and
a bounded excerpt of current code. The model selects a line that demonstrates
the shared operation and failure, indicates a different defect, or reports
uncertainty. The runner accepts a link only when all competing assignments have
been compared and exactly one finding on each side identifies one existing
thread. The new finding stays in the review summary and the original thread
continues to carry its policy.

A separate batched pass asks the review provider for evidence of fixes. Both
passes share the remaining byte budgets and deadline. In new packed v6 plans,
only the LLM verification calls draw from the remaining LLM quota. Older plans
keep their combined call limit. Missing decisions, budget exhaustion and
ambiguous groups keep the original obligations open.
The persisted fields and publication checks are described in
[ADR 0144](adr/0144-github-governed-recovery.md#verifying-open-findings-across-pushes).

On macOS or Linux, install both candidate wheels in a fresh virtual environment.
From any working directory, run the checkout's qualification script with that
environment's Python.

```sh
/path/to/venv/bin/python -I /path/to/checkout/scripts/qualify_v6_finding_equivalence.py -v
```

Python isolated mode excludes the working directory and `PYTHONPATH`. The script
checks that both product packages and the GitHub console script belong to their
installed distributions, then loads the checkout's `tests` package explicitly.
The fixtures drive the installed `review-sensei-github v6-run` command with
synthetic review findings, GitHub state and HTTP responses. They exercise all
four transports: local Ollama, direct Ollama Cloud, OpenRouter and native OpenAI.
No live PR, credential, provider inference or model installation is needed.

A unique match records `still_present` on the original thread. Conflicting
matches, unknown answer IDs and truncated responses leave the finding unresolved.
Each remote route rejects a missing usage counter. A refusal, malformed
distribution or non-unique answer is not evidence. The direct native routes
require a matching returned model and complete choice probabilities; OpenRouter
continues recording requested and observed model revisions separately. [System One response schema](https://openrouter.ai/docs/api/api-reference/systemone/submit-a-system-one-request.md).
Live route availability and decision accuracy still need evaluation.

## Extension and qualification

`ReviewDecisionProvider.evaluate(request, execution)` is independent of the
inactive comment-intent protocol. Register an explicit factory with
`DecisionRegistry`, or inject an adapter into `ReviewService` together with matching
`DecisionConfiguration`. Extensions use `DecisionExecution.execute` for each
physical attempt and retain closed-choice/request identity validation. To include
an extension's wire bytes in preflight packing, provide a side-effect-free
`serialize_request(request)` returning exactly the string passed to `execute`.
Without that hook, the host can preflight the shared state/question bounds only;
`execute` still applies all original limits. There is
no automatic plugin discovery or default adapter for an unknown provider.

See [ADR 0124](adr/archive/0124-review-engine-decision-providers.md) and the
[frozen evaluation plan](review-decisions-evaluation.md). Relevant wire contracts:
[Ollama structured outputs](https://docs.ollama.com/capabilities/structured-outputs),
[Ollama generate](https://docs.ollama.com/api/generate), [Ollama Cloud decision API](https://docs.ollama.com/capabilities/decision),
[OpenRouter System One](https://openrouter.ai/docs/api/api-reference/systemone/submit-a-system-one-request),
and [OpenAI Decisions](https://developers.openai.com/api/docs/guides/decisions).

## One provider default and per-role selection

Use `routing.default_profile` to select a common provider. Review and Decision
choose their models independently. Existing configurations can omit `routing`.
Decision requires `decision.enabled: true`, and a remote Decision route also
requires `decision.allow_remote: true`.

```yaml
schema: 1
routing:
  default_profile: cloud-ollama
decision:
  enabled: true
  allow_remote: true
```

The example uses the packaged DeepSeek Review model and the Clef Decision
model. Both use `OLLAMA_API_KEY`. These are the defaults for each profile
when the corresponding role is enabled.

| Profile | Review model | Decision model | Default credential |
| --- | --- | --- | --- |
| `local-ollama` | `qwen3.5:4b` | `qwen3.5:4b` | None |
| `cloud-ollama` | `deepseek-v4.1-flash:cloud` | `clef` | `OLLAMA_API_KEY` |
| `openrouter` | `deepseek/deepseek-v4.1-flash` | Set explicitly | `OPENROUTER_API_KEY` |
| `openai-compatible` | `gpt-4o-mini` | Set explicitly | `OPENAI_API_KEY` |
| `gemini` | `gemini-3.8-flash` | Set explicitly | `GEMINI_API_KEY` |

To change a single role, set `routing.review.profile` or
`routing.decision.profile`. Each accepts its own model through
`routing.review.model` or `routing.decision.model`. A Review model override
leaves the Decision model unchanged, even on local Ollama. Remove
`routing.decision` when you disable Decision. A shared default can remain.

Legacy `inference.backend` and `decision.provider` selections override the
shared default. Explicit settings for the same role must agree, including
`inference.model` and `decision.model` with their corresponding routing fields.
An empty legacy selector counts as omitted. Review command-line and
environment overrides apply only to Review.

For an independent Decision route in the core CLI, use
`routing.decision.profile: openrouter`, select a supported Decision model
and set `decision.upstream_provider`. In the example above, this would use
`OPENROUTER_API_KEY` for Decision while Review keeps `OLLAMA_API_KEY`.
Use a dedicated credential variable for a routed custom Review gateway.
Two origins cannot share a credential name. **Hosted v6 requires remote
Decision requests to use the Review provider's approved HTTPS origin and
credential.** Local Decision needs the local runner. Gemini is available in
the core CLI. Hosted v6 stops incompatible plans before inference.

## Optional Code routing

Ordinary reviews work with no coding harness installed. The default is off.
This example keeps one backend and three distinct models. The Code model
must already be configured and qualified for the selected coding harness.

```yaml
schema: 1
routing:
  default_profile: cloud-ollama
  code:
    model: code:cloud
decision:
  enabled: true
  allow_remote: true
integrations:
  autofix:
    enabled: true
    mode: propose
```

When specifying `routing.code` or an autofix mode, set
`integrations.autofix.enabled` explicitly. Use `false` to validate a dormant
route without starting Code. A pinned default-branch policy that cannot be
decoded as UTF-8 or parsed stops admission with `autofix_policy_parse_failed`.
Both CLI and hosted admission require the pinned mode to equal the operator's
enrolled mode. A mismatch in either direction returns `autofix_disabled`,
as does a disabled policy. A change to the pinned bytes or commit returns
`autofix_policy_changed` before parsing.

Set `routing.code.profile` to a named provider or to an independently
configured harness such as `codex` or `claude-code`. A profile override wins
over Code's existing configured default. Code's default wins over
`routing.default_profile`. With no selection, only a single configured
profile is unambiguous. Choose an explicit profile when prompted by
`autofix_choose_routing_code_profile`. An unavailable choice stays on hold.
A model-only override constrains that same selection. It never copies the
Review model, retries a different account or changes Decision.

`doctor` and `plan` report the repository request without starting Code or
reading its credentials. A dedicated preflight must also match the installed
[capabilities](../src/review_sensei/schemas/autofix-capabilities.schema.json)
to a fresh operator enrollment. The enrolled digest covers Code's adapter
settings, including endpoint and runtime limits. A qualified Ollama Cloud
adapter can share the common provider. A generic OpenAI-compatible endpoint
does not select a native ChatGPT account. Unknown transports, ambiguous
proxy destinations and unqualified combinations stay unavailable.
Review, Decision and Code never exchange tokens.

An incompatible capability document header or profile list type returns
`autofix_code_runtime_incompatible` before any profile is examined. A malformed
profile returns `autofix_code_capabilities_invalid`. Every profile must include
`reason`. Set it to `null` for an available profile and a reason code otherwise.

A null effort is valid in a capability listing. Selecting that profile stops
with `autofix_code_effort_unsupported` before authorization. The `keyed` flag
indicates support for operation replay and recovery. Synthetic fixtures also
require it. They use the `codex` fixture with `synthetic-model`, a null backend,
`native-only` context and `high` effort. Their separate grant requires synthetic
authentication, local inference and no network egress, including on hosted
runners. Fixture results cannot qualify an operator account.

`propose` requests a private preview. `explicit` additionally permits
considering a separate confirmation. `apply` permits evaluating a separately
qualified delegation. Neither mode authorizes writing by itself. Setting
`enabled: false` stops new work and leaves historical evidence intact.
See [ADR 0156](adr/0156-code-role-routing.md).

### Standalone Ollama CLI review and Decision

Select the review and Decision transports independently. This example shows the
inputs used to inspect the DeepSeek and Clef Cloud routes. The Clef CLI route
holds its Decision when the daemon registers a revision and the reply names
only the base alias.

```yaml
schema: 1
inference:
  backend: ollama-cli
  model: deepseek-v4.1-flash:1214-cloud
decision:
  enabled: true
  provider: ollama-cli
  model: clef:cloud
  allow_remote: true
```

```sh
review-sensei config show --config review.yml --explain
review-sensei plan --config review.yml --diff input.patch --json
review-sensei --config review.yml --diff input.patch --format json
```

The first two commands resolve the requested routes without inference. The
review command preflights the executable, daemon and model before dispatch.
The daemon owns Cloud sign-in. Use an explicit Cloud model tag for remote
inference. Local Decision uses the same CLI provider with a locally provisioned
Decision model and the default `allow_remote: false`. CLI configuration has no
HTTP endpoint or API-key fields.

Generative Ollama CLI output omits the daemon's stop reason. The review
service keeps an otherwise complete result partial whenever its discovery or
verification uses that output. The standalone JSON result and the structured
`--outcome` record `provider_completion: unqualified`.
Findings and native Decision receipts remain available. The review exits with
code 2, or code 1 with operational exit semantics. Local analysis checkpoints
retain the findings, Decision receipt and completion limitation together.
A restart can report the retained result with zero inference calls. Routes and
publication artifacts requiring authoritative completion metadata reject the
native CLI before dispatch.

The CLI asks native questions about the supplied state, with one ordered
`--ask` and its `--choice` flags per question. ReviewSensei checks the typed
answer inventory, probabilities, confidence, reported token usage, and the
model identifier registered in the daemon. The reply must report that exact
identifier. For an untagged local selection, the CLI uses the `:latest` tag.
The receipt keeps the configured alias as the requested model and records the
daemon's registered identifier as the observed model.
Ollama's documented `clef:cloud` response reports `clef`. When the daemon
registers `clef:27b`, that alias reply leaves the Decision incomplete with
`invalid_response`. Attempt telemetry can record the observed alias and
validated usage from a held reply. The Decision receipt requires a successfully
matched wire identifier. Proof of an immutable serving revision requires
separate provider evidence. Ollama documents a native alias smoke on synthetic
state at 0.40.6 or newer:

```sh
ollama run clef:cloud --ask 'Does the evidence support the finding?' \
  --choice supported --choice unsupported --format json < synthetic-state.json
```

To use the direct System One API, explicitly configure the `cloud-ollama`
Decision block above with its own model and credential reference. The primary
review configuration can use `ollama-cli`. Native CLI Decision is a standalone
route. Hosted and shadow qualification are separate.

[Ollama CLI reference](https://docs.ollama.com/cli) ·
[Clef Cloud model card](https://ollama.com/library/clef:cloud)
