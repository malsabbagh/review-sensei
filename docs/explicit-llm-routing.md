# Explicit LLM routing in the local ReviewSensei CLI

ReviewSensei requires a configured provider and model for live inference. There
is no fallback to Ollama or to an adapter's sample model. A fixture run is an
explicit test mode, not a fallback route.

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

## Local coverage and limits

| Operation | Route stage | Notes |
| --- | --- | --- |
| Primary review | `primary` | `config show --explain` reports route provenance without inference. |
| Named discovery stage | `primary-<id>` | A registered stable stage ID forms the stage suffix; punctuation maps to underscores. Prompt-only stages without an ID inherit primary. Duplicate/colliding IDs fail. |
| Enabled local Decision | `decision` | Can choose a different model on an already admitted literal-loopback Ollama Decision route, without changing its endpoint, credentials, or enablement. Remote, shadow, and transaction/recovery model changes are refused. |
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

Use the same `--stages-dir` or `--stage-overlays-dir` and optional
`--categories-dir` on `config validate`, `config show --explain` and review.
Include `--profile` when previewing a named run. The offline commands validate
registered discovery routes and enabled Decision settings without constructing
a provider. The explanation includes effective model sources. Selecting a
route alone never loads a stage or enables Decision.

This local routing contract does not change the currently signed GitHub Actions
workflows, their existing variable bridge, or how they admit provider
credentials. Hosted reply, reassessment, evidence verification, decision,
finding equivalence and shadow routes retain their existing controls. Do not
expect the signed release to pick up `.sensei.yml` or new stage variables from
this checkout. Ordinary retained GitHub **Verify** reuses existing evidence and
does not acquire an inference route. ReviewSensei's Autofix invokes the separate
CodeSensei workflow; a Review route is not a CodeSensei configuration.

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
without matching evidence reject explicit reasoning. This option is also
unavailable for transaction and recovery operations, Architecture Semantic
and hosted stages. First-party Chat sends `max_completion_tokens` without
a temperature override; custom compatible endpoints retain their existing request shape.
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
