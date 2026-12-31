# Standalone native CLI review (candidate)

A standalone operator may explicitly select `codex` or `muse-cli`.
The `gemini-cli` selector reports an unqualified route before launch. These
selectors are separate from the OpenAI or Gemini APIs. Hosted
GitHub V6, independent native Decision protocols, live evaluation, cross-adapter
discovery overrides and non-POSIX use are not admitted by this change.
Selecting one of these routes does not enable Decision, authenticate a
provider, or qualify the operator's login or model. Existing API routes and
credential bindings are unchanged.

| Selector | Explicit model | Effort | Result contract |
| --- | --- | --- | --- |
| `codex` | Configured model ID | explicit `low`, `medium` or `high` | one native completed text turn; no daemon, persisted session, tools or gateway fallback |
| `gemini-cli` | Configured model ID | no portable effort control | unavailable pending qualification of explicit primary-model attribution |
| `muse-cli` | Configured model ID | explicit `low`, `medium` or `high` | one text-only model task and completed native run; no active workspace tools or persisted session log |

The native child runs with a temporary working directory, not the repository,
and receives only the admitted review prompt on standard input. The installed
engine still checks the actual findings, locations, evidence and approval rules.
Read-only arguments and a fixed invocation are not proof that a particular
account/organizational CLI configuration excludes all personal context. An
operator must separately qualify an isolated native login and its no-tools
policy before sending any real work. Do not point the binding at an existing
personal home, copy auth files, or change organizational policies. Initial
qualification should use only a synthetic diff and the exact approved native
account/model. Gemini CLI's provider availability and behavior are separately
subject to its access transition and the installed version.

## Operator binding and no-call inspection

Set the following *operator environment* values for the selected adapter. The
prefixes are `REVIEWSENSEI_CODEX_CLI_`, `REVIEWSENSEI_GEMINI_CLI_`, and
`REVIEWSENSEI_MUSE_CLI_`. No repository YAML or command from a model can choose
the executable, credentials, arguments or egress destination.

- `EXECUTABLE`: absolute path to the installed, operator-qualified binary.
- `SHA256`: the exact SHA-256 of that executable.
- `VERSION`: its exact release version as returned by `--version`.
- `HOME`: a separately provisioned, operator-approved isolated login home
  using the native CLI's authentication, not the current user's home.

The transport passes the configured model ID unchanged. The operator qualifies
that model and protocol against the pinned executable version. Use the existing
shared routing syntax for the model and any supported effort.

```yaml
schema: 1
llm:
  tools:
    review:
      stages:
        primary:
          provider: codex
          model: example-review-model
          reasoning: medium
```

Run `review-sensei config show --explain` and
`review-sensei plan --diff input.patch --json` before reviewing. These do not
run the executable or send a model call. A configured host binding is not a
successful version, identity or authentication probe. The live standalone
entry point is `review-sensei --diff input.patch --format json`. An absent,
changed or unqualified launch fails closed. No custom HTTP origin/API key,
arbitrary native options, or output token cap can be silently inherited by a
native adapter. Stage overrides incur their own existing work admission and
are limited to the already admitted adapter; unsupported stage/host combinations
hold before sending anything.

## Evidence and limits

Each attempted model stage consumes the engine's original work allowance. A
native process launch is not evidence of how many upstream requests or
subscription charges occurred. Keep model identity and usage unknown when not
reported, and keep provider counters distinct from the original engine limits.
The terminal output must unambiguously complete one text-only result; model
conflicts, unsuccessful or ambiguous output, timeouts, and tool evidence hold
without automatic correction or retry. The
[Gemini CLI headless protocol](https://geminicli.com/docs/cli/headless/)
does not guarantee explicit primary-model attribution for the completed result.
The route stops before any executable probe or prompt dispatch pending a
qualified contract. Offline parser fixtures distinguish matching, mismatched and
aggregate-only evidence. Aggregate usage can include utility models.
Completed local-session replay cannot relaunch the same attempt. The native
version, executable digest, isolated operator binding, canonical executable
path and effort participate in the existing transaction identity. The identity
stores path hashes. An old review can only resume with its original login home
and executable binding.

Run `tests/core/test_native_cli_provider.py` with the exact installed candidate
for counted synthetic processes, output and deadline caps, wrong/truncated
output, rejected tool activity, durable local replay and hosted refusal.
Those fixture results do not qualify real external accounts or current model
availability. Live native qualification and Daybreak security assessment are
separate from the deterministic CI.

## Embed one explicitly granted primary call

A local embedding host can use `TransportRequest` and `NativeTransportPolicy`
from `review_sensei.llm_routing`. Start with the independently selected native
configuration and defer credential lookup. Resolve the request against that
configuration. If explicitly selected, a `RouteCompatibility` implementation
checks the same versioned request. It receives public route metadata only.
Instantiate the provider through its ordinary product credential boundary
after resolution. Options contain route settings only.

Use `pack_primary` and `primary_intent_digest` from
`review_sensei.request_packing` to bind the screened packet. The native host
issues a `DispatchGrant` and supplies its current-grant check, the route and the
original `DispatchJournal` in `AdaptedDispatch`. Pass that object and the plan
to `dispatch_primary` explicitly. Journal creation is an explicit local
operation in an owner-only POSIX directory. Per-task call and byte ceilings
are fixed at creation.

A grant is single-use. Launch refusal can settle as `not_sent`. After an
attempted send, absence of a confirmed outcome holds the original reservation.
Reconciliation needs an independent native receipt. A terminal replay returns
accounting state without entering the provider. An explicit additional attempt
still passes the native call, retry, output and deadline gates. Missing prices
remain unknown. Provider charges and versioned estimates are distinct.

Omit the adapted context for new calls to select the standalone route. Retain
the original journal and immutable grant for outstanding attempts. This local
API does not change the hosted workflow or add a route activation flag to the
command line.

## Inspect a checkpointed transport attempt

A host that requires snapshot-backed evidence calls
`prepare_native_evidence_binding` with the original snapshot, independent
grant, pinned roots, selection bytes and digest, approved policy digest and
screened request digest. Put the binding digest in `DispatchGrant.checkpoint`
and call `DispatchJournal.bind_checkpoint` before the attempt. The private
journal stores only commitments. It retains a claim marker and checks the
terminal receipt's digest on replay. Shared workspace v1 stays frozen.

```sh
review-sensei workspace inspect-transport --journal "$journal" \
  --dispatch-grant "$dispatch_grant" --snapshot "$snapshot" \
  --snapshot-grant "$snapshot_grant" --selection "$selection" \
  --selection-digest "$selection_digest" --approved-policy "$policy_digest" \
  --repo "app=$app_dir"
```

The command checks the supplied evidence again and returns a redacted status.
An unchanged settled response reports `response_received` with
`next_action: inspect` and inspect-only authority. The journal attests to
dispatch accounting. Replay requires separately verified review content.
Pending attempts and missing or damaged journals hold. A known launch
refusal stays visible separately. Snapshot scope, tree, policy and selection
changes require new native admission for a new operation. Restore the original
immutable inputs to inspect a retained attempt after discarding a derived cache.

A copied or re-created journal has a different local identity. Preserve the
original authoritative file while attempts remain outstanding. After native
reconciliation and retention, operators can purge the discarded projections
and their corresponding private grants and journal together. Omit the
checkpointed route for new invocations while continuing to inspect previously
admitted attempts. The inspector has no transport, approval or publication
entry point.
