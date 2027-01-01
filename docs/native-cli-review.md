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

1. Resolve `TransportRequest` against the selected `NativeTransportPolicy`
   in `review_sensei.llm_routing`. The optional `RouteCompatibility` checker
   sees public route metadata only. Load credentials through the native
   provider after resolution.
2. Create a `DispatchJournal` in an owner-only POSIX directory. Fix the
   task's call and byte limits at creation. Bind the screened packet with
   `pack_primary` and `primary_intent_digest` in `review_sensei.request_packing`.
3. Issue a single-use `DispatchGrant`. Create a `DispatchGrantFence` for that
   exact grant and supply it with the current-grant check, route and journal in
   `AdaptedDispatch`. Pass it and the plan to `dispatch_primary`. For scoped
   HTTP, also supply the
   [joint authorization callback](data-handling.md#optional-final-outbound-verification).

```python
from review_sensei.transport_intent import AdaptedDispatch, DispatchGrantFence

fence = DispatchGrantFence(grant)
adapted = AdaptedDispatch(policy, route, grant, journal, grant_is_current, fence=fence)
```

The host retains the fence and synchronously calls `fence.revoke()` when it
withdraws the grant. Share that same fence with every user of the grant.
Revocation is permanent. A new authorization requires a new grant and fence.
The synchronous host check runs outside the tracker lock and journal
transaction. Its elapsed time counts against the deadline. ReviewSensei
checks the local fence inside the transaction and at final authorization,
including after the joint callback when outbound privacy is active.
An exchange already released remains subject to ordinary settlement.

Each new attempt must pass call, retry, output and deadline checks. To use
the standalone route for new calls, omit the adapted context. This is a
local API with no hosted workflow change or command-line activation flag.

## Inspect a checkpointed transport attempt

Before dispatch, call `prepare_native_evidence_binding` with the original
snapshot, independent grant, pinned roots, selection bytes and digest,
approved policy digest and screened request digest. Set
`DispatchGrant.checkpoint` to the binding digest and call
`DispatchJournal.bind_checkpoint`. This private binding leaves workspace v1
unchanged.

```sh
review-sensei workspace inspect-transport --journal "$journal" \
  --dispatch-grant "$dispatch_grant" --snapshot "$snapshot" \
  --snapshot-grant "$snapshot_grant" --selection "$selection" \
  --selection-digest "$selection_digest" --approved-policy "$policy_digest" \
  --repo "app=$app_dir"
```

The inspector rechecks the evidence and returns a redacted result with
`inspect_only` authority. It never dispatches, approves or publishes.

| State | Next action | Meaning |
| --- | --- | --- |
| `unclaimed` | `inspect` | No recorded claim |
| `not_sent` | `inspect` | Confirmed refusal before send |
| `pending` | `hold` | Keep the reservation until an independent native receipt settles it |
| `response_received` | `inspect` | Usage settled. Replay requires separately verified review content |
| `unverified` | `hold` | The original evidence or journal could not be verified |

Retain the original grant, inputs, journal and continuity file. A copy has
a different identity. Changes to scope, tree, policy or selection require
new admission. Follow the [recovery rules](adr/0179-opt-in-native-transport-intents.md)
before any restore or purge.
