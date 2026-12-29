# Explicit LLM routing in ReviewSensei

ReviewSensei requires a configured provider and model for live inference. There
is no fallback to Ollama or to an adapter's sample model. A fixture run is an
explicit test mode, not a fallback route.

[ADR 0169](adr/0169-explicit-inference-routes.md) explains the selection rules
and how they interact with named profiles and adapter capabilities.

## Source and precedence

For each supported live stage, from highest to lowest priority:

| Source | Example for Review primary |
| --- | --- |
| Explicit options | `--provider openai-compatible --model gpt-4o-mini` |
| Stage environment | `SENSEI_REVIEW_PRIMARY_PROVIDER`, `SENSEI_REVIEW_PRIMARY_MODEL` |
| Review tool environment | `SENSEI_REVIEW_PROVIDER`, `SENSEI_REVIEW_MODEL` |
| Global environment | `SENSEI_PROVIDER`, `SENSEI_MODEL` |
| Shared stage route | `llm.tools.review.stages.primary` |
| Shared Review route | `llm.tools.review.default` |
| Shared global route | `llm.default` |
| Native routing | `.reviewsensei.yml` `routing.review` or `inference` |

Set variables in the current process environment, such as through a macOS/Linux
shell or PowerShell. Unset and whitespace-only values do not override lower
layers. `REVIEWSENSEI_PROVIDER` and `REVIEWSENSEI_MODEL` are aliases for the
primary stage environment keys only; conflicting alias and canonical values
are errors. A model-only override needs a compatible provider. Changing
providers cannot borrow a model, custom endpoint, or credential alias bound
to another provider. Existing adapter and endpoint validation still applies.

Put shared defaults in the repository root, alongside `.reviewsensei.yml`:

```yaml
schema: 1
llm:
  default:
    provider: openai-compatible
    model: gpt-4o-mini
  tools:
    review:
      stages:
        primary-style-check:
          model: gpt-4.1-mini
```

Shared defaults take precedence over native Review routing even if both files
are present. `.reviewsensei.yml` remains the policy file for permissions,
egress and feature settings; shared routing cannot change
those settings. Neither YAML file nor model-selection variables should contain
keys. A named provider profile still has a fixed permitted destination and
model; choose the model explicitly from one of the supported sources.

## OpenAI and compatible services in the local CLI

Use `openai` for first-party Chat Completions. The CLI uses
`https://api.openai.com/v1/chat/completions` and looks for `OPENAI_API_KEY`
by default. It rejects custom endpoints and the custom endpoint opt-in.
Preview a primary route without sending a request by running

```sh
SENSEI_REVIEW_PRIMARY_PROVIDER=openai \
SENSEI_REVIEW_PRIMARY_MODEL="${REVIEW_MODEL:?set an explicit model}" \
review-sensei config show --explain
```

Use `openai-compatible` for an approved gateway that implements the Chat
Completions format. A gateway can report an HTTP error after forwarding a
request. The CLI keeps the output reservation and does not retry automatically,
including for HTTP 429. Set its HTTPS base URL, opt in to that endpoint, and
name the gateway's credential variable in native configuration. For example,
an existing gateway profile in `.reviewsensei.yml` can use

```yaml
schema: 1
routing:
  review:
    profile: openai-compatible
    model: gateway-model
advanced:
  endpoint:
    base_url: https://gateway.example.test/v1
    allow_custom_endpoint: true
    credential_env: GATEWAY_API_KEY
```

Existing `openai-compatible` routes without a custom host keep their
first-party endpoint and request format. The selectors have distinct names
in route records and `provider_options`. If you switch to `openai`, update
or unset `REVIEWSENSEI_PROVIDER` when setting the canonical variable, and
use `provider_options.openai` for any native effort. A local Review route
does not grant hosted access or enable Decision.

## Local coverage and limits

| Operation | Route stage | Notes |
| --- | --- | --- |
| Primary review | `primary` | `config show --explain` reports route provenance without inference. |
| Named discovery stage | `primary-<id>` | A registered stable stage ID forms the stage suffix; punctuation maps to underscores. Prompt-only stages without an ID inherit primary. Duplicate/colliding IDs fail. |
| Enabled standalone Decision | `decision` | Configure the native provider and model in `decision`. An admitted literal-loopback Ollama API Decision additionally permits the existing local model override. Remote, shadow, and transaction/recovery model changes are refused. |
| Live evaluation | `evaluation` | Requires existing live and, for remote calls, egress approvals. Fixture evaluation does not resolve a model. |
| Semantic architecture audit | `architecture-semantic` | Explicit `--provider-profile` and matching model required when enabling live inference. Existing endpoint permits remain. Plan/verify and deterministic checks are not inference stages. |

For example, a discovery stage with `id: style-check` can use
`SENSEI_REVIEW_PRIMARY_STYLE_CHECK_MODEL`. A native ID can use all 64
characters even with the routing prefix.
An unprofiled stage can select a model and qualified reasoning on the same
transport. When no route source supplies a field, discovery can reuse the
admitted primary provider or model. A different provider cannot borrow the
primary model. A named remote run can narrow a stage to its declared
`local-private` profile with an explicit, matching local route. Neither
transaction nor recovery operations accept changed stage bindings.

`ollama-cli` selects the native `ollama run` transport for standalone review on
POSIX systems.
Select an installed model explicitly with `--provider ollama-cli --model <id>`
or `inference.backend` and `inference.model`. The adapter connects to the
loopback Ollama daemon. It reads the daemon's installed model inventory before
passing the prompt to `ollama run`. ReviewSensei JSON-encodes prompts containing
media extensions so the CLI receives the filenames as text. Use `local-ollama`
or `cloud-ollama` to select the respective HTTP API.

The CLI accepts a native `think` value in `provider_options.ollama-cli`. The
allowed flag values are `true`, `false`, `low`, `medium` and `high`, subject to
the selected model's capabilities. The CLI uses the daemon's output token
allowance. An explicit numeric `max_output_tokens` requires an API backend.
Timeout, response byte limits and review work budgets still apply. Standalone
evidence verification uses the review adapter. The separately enabled
[Decision role](review-decisions.md#standalone-ollama-cli-review-and-decision)
has its own settings. Hosted inference and live evaluation do not admit this
CLI backend.

Use the same `--stages-dir` or `--stage-overlays-dir` and optional
`--categories-dir` on `config validate`, `config show --explain` and review.
Include `--profile` when previewing a named run. The offline commands validate
registered discovery routes and enabled Decision settings without constructing
a provider. The explanation includes effective model sources. Selecting a
route alone never loads a stage or enables Decision.

## Hosted v6 candidate

These changes apply to the source workflow and matching wheels in this
checkout. The signed `@v6` release has its own workflow and package pins.
Changing the repository variables alone cannot upgrade that release.

The workflow reads `.reviewsensei.yml` and `.sensei.yml` only at the selected
trusted policy commit. It checks the presence and exact bytes of both files
and the JSON registrations under `.reviewsensei/{stages,stage-overlays,categories}`.
The pull request head, event text and working directory cannot supply routes.
Only native policy can enable a feature, authorize remote Decision or change
an endpoint. The planner selects a symbolic credential without reading its value.

### Choosing a Chat endpoint

| Primary selector | Destination | Hosted credential |
| --- | --- | --- |
| `openai` | `https://api.openai.com/v1/chat/completions` | `OPENAI_API_KEY` |
| `openai-compatible` without a custom endpoint | Same first-party endpoint as before | `OPENAI_API_KEY` |
| `openai-compatible` with a trusted HTTPS gateway | The gateway declared in native policy | `OPENAI_COMPATIBLE_API_KEY` |

For the first-party route, set `SENSEI_REVIEW_PRIMARY_PROVIDER=openai`
and explicitly select the model with `SENSEI_REVIEW_PRIMARY_MODEL`. Remove
or update a conflicting `REVIEWSENSEI_PROVIDER`. The two selector names
remain distinct in plans, provider options and replay even at the same URL.
An enabled first-party Decision continues to use its own model and
`/v1/decisions` protocol under the existing same-origin grant.

For a gateway, the trusted `.reviewsensei.yml` must select
`openai-compatible` and include an endpoint block such as

```yaml
advanced:
  endpoint:
    base_url: https://gateway.example.test/v1
    allow_custom_endpoint: true
    credential_env: OPENAI_COMPATIBLE_API_KEY
```

The managed caller does not forward a gateway key. After reviewing the
destination, an operator can add the following mapping under the calling
job's `secrets` in a separately managed caller using the matching workflow.

```yaml
OPENAI_COMPATIBLE_API_KEY: ${{ secrets.OPENAI_COMPATIBLE_API_KEY }}
```

Use a credential issued for that gateway. The workflow selects only the
planned reference. A missing gateway key, runtime endpoint change or request
for first-party Decision on a gateway stops before inference. Keep custom
callers under operator control. Managed migration and approval recovery that
require canonical caller bytes cannot attest a customized caller.

`host-plan` and the workflow reject other gateway credential names before
checking key availability. For hosted Chat, only a first-party HTTP 429
with a complete, well-formed status line and header block releases the
output reservation and permits the normal retry allowance. All other HTTP
errors and redirects keep the reservation without automatic resubmission.
This includes a gateway 429. The adapter does not read the error body.
Both local and hosted callers keep the full output reservation after a
first-party HTTP 5xx response, regardless of which Chat selector they use.
A server error cannot prove that generation never started.

Both Chat selectors expect one choice. If supplied, its `index` must be
the integer zero. A local opener may omit HTTP status. An explicit status
must be 200 even when a partial response contains parseable review text.
Local readers may omit framing metadata. If they supply a `Content-Length`,
it must match the bytes received. Chunked HTTP requires a complete final
chunk and trailer terminator. Mixed or duplicate framing stops the review.
When present, a single `Content-Type` must declare `application/json` with
an optional UTF-8 charset. An event stream cannot establish completion,
even when its body happens to be a complete JSON object.
Both hosted Chat selectors require HTTP 200, a complete body, an explicit
`assistant` message, `finish_reason: stop`, a model matching the requested identifier
exactly, and positive integer `prompt_tokens`, `completion_tokens` and `total_tokens`
that add up. An explicit `object` must be `chat.completion`. A streaming
response or a choice with `delta` cannot supply a review, even if a full
message is also present. Non-null `incomplete_details` on the response,
choice or assistant message stops the review even with a normal finish.
A filtering flag on the prompt or completion
stops approval even when the finish reason is `stop`. An explicit
`filtered` flag on the reply, prompt, choice or assistant message must
be boolean false, even when the nested categories are clear. A recognized filter
category must be an object with a boolean `filtered` field. The
`prompt_filter_results` list is optional. This adapter sends one prompt,
so it accepts at most one result with a `content_filter_results` object.
If present, `prompt_index` must be the integer zero. Reported input
token counts must fit the prompt total. Cache counts can overlap text,
image and audio counts. Generated text requires a positive completion count within the
request's output limit. At least one completion token must remain for text
after deducting reported reasoning, rejected prediction and audio tokens.
Accepted prediction tokens count toward the text. The HTTP response must have
one exact `Content-Length` or a complete chunked transfer, including the
empty line after the trailers. The reader validates hexadecimal sizes and
each chunk delimiter before accepting the response. Trailers cannot
redeclare `Content-Type`, `Content-Length` or `Transfer-Encoding`. It allows up to 64 KiB
of chunk headers and delimiters in total and 16 KiB of trailers including
the final empty line. Connection close alone cannot prove delivery.
Hosted Chat uses the built-in HTTPS transport. It rejects custom openers,
responses without the current request's deadline, header parsing defects
and invalid JSON numbers such as `NaN`. Each connection attempt, proxy tunnel,
TLS handshake, upload and read uses the remaining request budget. The
caller stops waiting for DNS at the same deadline. Up to four system
lookups per process can remain in flight. Late results cannot start a
connection. A slow or incomplete response retains its reservation and
cannot approve a review.
If an alias returns a different identifier, choose a supported model that
the service echoes exactly. A missing or inconsistent
receipt withholds approval even when the text contains a valid empty review.
Local gateways may omit these fields. Missing counters stay unknown.
The difference between total and prompt counts still has to fit the
transmitted output limit when the completion count is absent.
If reported counts contradict one another or the nonempty prompt and
reply, the local adapter returns the text without usage metadata.

### Stage settings

For a built-in role, set a non-secret repository variable such as
`SENSEI_REVIEW_REPLY_MODEL` or `SENSEI_REVIEW_PRIMARY_REASONING`. The two jobs
read the same explicit list of variables. Stage settings take precedence over
Review and global settings. The primary aliases and file precedence above
also apply. The following example selects a model for a stage with the
registered ID `style-check` and sets reasoning for replies. Both use the
previously authorized first-party Chat endpoint.

```json
{
  "review": {
    "primary-style-check": {"model": "gpt-5.1", "reasoning": "off"},
    "reply": {"model": "gpt-5.1", "reasoning": "medium"}
  }
}
```

Put that JSON in `SENSEI_STAGE_ROUTES`. The limit is 16 KiB of UTF-8 and 64
entries per tool. Only `provider`, `model` and `reasoning` are accepted in
each entry. Use canonical stage IDs. A map entry and a fixed variable for
the same field must agree. Unknown Review stages, duplicate keys, normalized
ID collisions, unsupported reasoning and attempts to supply credentials or
URLs stop planning. Arbitrary environment variable names cannot register a
stage. A route never creates a stage or enables a disabled role.

| Role | Hosted behavior |
| --- | --- |
| `primary`, `primary-<id>` | Discovery may select an explicit model and qualified effort on the admitted Review transport. |
| `reply`, `reassessment`, `prior-verification` | Each inherits primary unless configured. |
| `evidence-verification` | Requires Decision. Uses the Review transport for evidence checks. |
| `decision`, `finding-equivalence` | Require an existing Decision grant. Model selection preserves the configured protocol, origin, credential reference and upstream policy. |
| `decision-shadow` | A separate route override is refused. An existing shadow study retains its own limits and cannot change real review replay. |

The pinned run verifies the workflow digest before selecting the key. A
changed revision, model, effort, adapter evidence, upstream or credential
binding holds the operation. Replay uses the same role identities. Ordinary
retained **Verify** reuses the existing evidence with no model call. Autofix
keeps its separate CodeSensei entry point. [Proposed ADR 0157](adr/0157-hosted-decision-role-isolation.md)
describes offline inspection only. Independently credentialed or mixed-origin
hosted Decisions remain unavailable.

### Diagnosing a held Chat review

Look for `provider_diagnostic` in the job log. The warning reports a fixed
failure category and, when available, HTTP status, a recognized finish reason,
a recognized provider error code and bounded provider-reported token counts.
HTTP rejections leave the error body unread. A 429 alone cannot identify a
quota problem. Missing counts stay unknown.

If a transient failure leaves too little local output space for a retry,
`transport_retry_stopped` records the call count, decoded output bytes and
reserved bytes. A lost response can leave zero decoded bytes and the full
allowance reserved. When the reservation alone prevents a retry, the
terminal result remains `v6_batch_unverified:provider_failed` and the log
records `stopped_by=output_budget`. If the decoded bytes alone leave too
little room for the minimum response, the terminal result is
`v6_batch_unverified:output_budget`. Neither result establishes that the
provider reached a completion token limit. Keep the reservation until the
original operation is accounted for.

A completion marked `length`, filtered, refused or incomplete cannot produce
an approval even if its text contains valid JSON with zero findings. A
completed answer with zero findings still passes through the ordinary
coverage and publication checks. No new retry or output allowance is granted.

## Reasoning and provider-native options

A route may add `reasoning: off|low|medium|high`. Use `--reasoning`,
`SENSEI_REVIEW_<STAGE>_REASONING`, `SENSEI_REVIEW_REASONING`, or
`SENSEI_REASONING` at the same precedence as provider/model. An omitted
preference sends no reasoning parameter; `off` is explicit, never a synonym
for a low effort value.

Adapter-native options are configuration or invocation only:

```yaml
schema: 1
llm:
  tools:
    review:
      default:
        provider: openai-compatible
        model: gpt-6.3-astra
        provider_options:
          openai-compatible:
            reasoning_effort: xhigh
```

The equivalent invocation option is
`--provider-options '{"openai-compatible":{"reasoning_effort":"xhigh"}}'`.
These are validated adapter options, not arbitrary request fields. Only the
effective provider's map is applied. A selected unknown field, an unsupported
model/option pair, or a conflict between portable and native reasoning fails
before inference; changing a route never forwards another provider's options.

The packaged, versioned capability manifest records exact adapter evidence; it never picks a model. This slice follows the common Chat capability subset:
`gpt-6.2-sol` (`medium`), `gpt-6.3-astra` (`low`, `medium`, `high`,
`xhigh`, not `max` for Chat), and legacy `gpt-5.1` (`none`, `low`,
`medium`, `high`). Portable `off` maps to `none` only where supported.
Local Primary, unprofiled discovery stages and live Evaluation accept
reasoning on the qualified first-party endpoint. Custom endpoints and models
without matching evidence reject explicit reasoning. Hosted v6 Review roles
use the same Chat capability checks. New reasoning overrides are unavailable
for local transaction and recovery operations,
Architecture Semantic and native Decision protocols. First-party Chat sends
`max_completion_tokens` without a temperature override. Custom compatible
endpoints retain their existing request shape.
See the [OpenAI API parameter reference](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create).

When a layer declares a provider/model pair, its effort and native options
belong to that pair. If a higher layer changes the pair, those preferences
are discarded and `config show --explain` reports the source. A standalone
portable preference can inherit but still must validate against the selected
model and exact wire profile. The explain output identifies the capability
profile and catalog digest for an admitted reasoning preference.

An already admitted OpenAI Decision uses the separate typed `/v1/decisions`
protocol. It does not accept this release's Chat or Responses reasoning
options. A higher explicit Decision pair can keep that independent route and
displace an old pair's reasoning; a standalone reasoning preference that
still applies to Decision is refused before dispatch. ReviewSensei's OpenRouter
adapter retains its requested endpoint order, no-fallback and required-parameter
policy. An omitted or malformed observed upstream is unknown, not assumed to
be the requested family or endpoint variant.

## Operational allowances

A route can specify operational values independently of its provider, model
and reasoning. These settings alone never enable inference. For each field,
an explicit CLI option wins, followed by stage, Review and global environment
settings, then the same scopes in `.sensei.yml`, then native
`.reviewsensei.yml` under `advanced.resources`. Changing a model or provider
preserves the other operational choices. An immutable named profile rejects
a conflicting output or timeout setting.

This example adds budgets to existing explicit routes in `.sensei.yml`.

```yaml
schema: 1
llm:
  default:
    timeout_seconds: 120
  tools:
    review:
      default:
        max_retries: 0
      stages:
        primary:
          max_output_tokens: 8192
          context_output_reserve_tokens: 8192
          max_calls: 6
        evidence-verification:
          max_output_tokens: 4096
```

| Field | Effect |
| --- | --- |
| `max_output_tokens` | A positive exact integer requests a generation ceiling. `provider_default` omits the field on a supporting adapter. The provider may apply its own limit. |
| `context_output_reserve_tokens` | Planning headroom in a qualified context. Must cover any numeric wire allowance. It never selects a wire limit or declares a model's capacity. |
| `timeout_seconds` | Configured values accept up to 3,600 seconds. An explicit CLI timeout accepts positive platform-supported durations. The remaining review deadline can shorten either. |
| `max_calls` | Stage dispatch ceiling from 1 to 64, within the original review allowance. Every actual attempt counts. |
| `max_retries` | Stage retry allowance from 0 to 2 shared by retries and corrections. Zero disallows a second attempt. The review's existing retry rules still apply. |

For example, `SENSEI_REVIEW_PRIMARY_MAX_OUTPUT_TOKENS` overrides
`SENSEI_REVIEW_MAX_OUTPUT_TOKENS` and `SENSEI_MAX_OUTPUT_TOKENS`.
A registered `style-check` stage accepts
`SENSEI_REVIEW_PRIMARY_STYLE_CHECK_MAX_OUTPUT_TOKENS` locally. Hosted
custom stages use the existing `SENSEI_STAGE_ROUTES` map. Supply only
ordinary generation settings there. Native Decision has its own budget and
protocol and rejects generation-only stage overrides.

Preview the effective policy offline against a configured route.

```sh
review-sensei config show --explain --max-output-tokens 8192 --max-retries 0
```

The other flags are `--context-output-reserve-tokens`, `--timeout-seconds`
and `--max-calls`. Check `wire_output_tokens`, the source labels, effective
calls, transport retries, output corrections, deadline and byte allowances.
Ordinary OpenAI-compatible, Gemini and OpenRouter routes request 32,768
output tokens by default. The [packaged generation policy](../src/review_sensei/schemas/review-provider-profiles-v1.json)
lists the affected backends and the value shown by `config show --explain`.
Ordinary Ollama routes leave the field unset. A larger allowance can increase
cost and does not establish model capacity. Set `max_output_tokens: 2048`
explicitly to keep the previous ceiling or use `provider_default` to omit
the field on a supporting adapter. Explicit integers can exceed 32,768.
Named profiles keep their declared limits. A route that requires a numeric
ceiling rejects an omitted limit before transport.

A valid completed review can have zero findings. An incomplete response,
a length stop or absent text cannot clear pending work. A failed call can
consume the full response-byte reservation until its outcome is known.
ReviewSensei never increases the wire allowance and replays a paid call
automatically. See [work planning](shared-review-work.md#planning-and-response-space)
and [ADR 0171](adr/0171-explicit-stage-budgets.md).

See [standalone native CLI review](native-cli-review.md) for the operator-only
binding and unavailable hosted or protocol combinations.

For an already enabled standalone native OpenAI Decision role, the role route
selector accepts either `openai` or the legacy `openai-compatible` spelling.
Both still select the admitted first-party native Decision protocol, model and
credential, never Chat, a compatible gateway, or Codex. An override cannot
enable the role, change its remote model, or attach Chat provider options.
