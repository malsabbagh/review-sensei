# One-step PR repair delegation

**Proposed, disabled by default.** The ordinary preview and
[explicit apply](autofix-publication.md) paths remain separate. This mode
would allow one fresh human PR conversation comment to delegate a specific
same-repository repair. No deployment, credential or unattended authority
is granted by these modules or their synthetic tests.

## Eligibility

Before enabling a repository, the owner must verify and retain three separate
decisions in a private, trusted location.

1. An accepted authorization design that explicitly permits the exception to
   manual inspection for this mode.
2. A successful explicit-apply qualification for this runtime, repository and
   publisher, including the independent review and CI observations. A
   synthetic run, delegated receipt, individual green check or unsigned status
   report cannot qualify a live installation.
3. The owner's explicit opt-in for the permitted actor, current policy, scope,
   route, builds and expiry.

The enrollment pins the digests of those records, the installed executable,
the exact review and code builds, the scope policy, numeric actor and
publisher, and whether evidence is synthetic or live. The policy binds a
single finding, required evidence, path, permitted reads, behavior and
independent oracle. Only a trusted operator may provision the dedicated
delegation key. Never accept this configuration from a PR, comment, artifact
or candidate.

## Human instruction and publication

The proposed command is a new, unedited conversation comment such as
`@reviewsensei autofix RS-12ABCD`. The host must verify its human author,
freshness, role, command grammar and unique current finding. Exclude replies,
bot activity, updates to existing comments, pushes and CI. A request
authorizes at most one implementation and one conditional branch update.
It gives no permission to approve, merge, dismiss feedback or start a
follow-up repair.

Before submitting the normal keyed proposal, call `begin_delegation` and
persist the sealed initial instruction exactly once. Its original request
remains proposal-only. The separate instruction covers the whole request,
comment, owner decisions, permitted effects, publisher identities and expiry.
The review owner must reopen the original native evidence and repeat intake
after verification. Call `bind_delegation` with the same event and newly
authenticated proposal. Any difference in source, actor, evidence, current
scope, qualification or policy stops publication.

Record the resulting `sensei.autofix-publish-delegated/1` authorization
before dispatch. It selects the original comment with source kind
`delegated_issue_comment`. It has no manual inspection timestamp. Its
`delegation_sha256` covers the complete signed instruction and
`qualification_sha256` selects the prior explicit qualification. The
publisher must independently authenticate its private owner policy,
reconstruct the initial instruction and check a fresh publication grant
with null inspection time. The normal checks on exact parent, tree, signing,
DCO and verified attribution still apply. No sign-off or identity is inferred
from the delegation.

## Recovery

Both apply modes derive the same writer key from the proposal. Duplicate
events must reopen the first instruction, authorization and receipt. An
ambiguous effect requires read-only reconciliation with the original
authorization. An edit, dispute, lost permission or changed policy stops
further sends. Disable delegation and revoke the publisher policy to stop
new work. Keep the original role key for reconciliation together with
private records, budget holds and disputed evidence.

After a confirmed commit, report its identity and separately observe fresh
review, CI and native approval. A new finding awaits another human decision.
See [ADR 0162](adr/0162-autofix-delegation.md).

## Installed synthetic exercise

Use the same five installed wheel and fixture arguments as the
[hosted preview](autofix-hosted-ingress.md) with
`tests/qualification/qualify_autofix_direct.py`. It runs the trusted
fixture handler in fresh processes with the normal issue-comment grammar.
The ordinary workflow has no delegated handler.

The issuing comment must postdate the owner's recorded decision. A comment
in the same second cannot establish ordering. Both ingress and the direct
handler require a valid UTC timestamp with whole seconds and a literal
`Z` suffix. A malformed time stops before the event is saved. The handler
stores the signed delegation before generation and binds it to the proposal
after independent verification. A duplicate delivery may resume observation of that same
operation. A new comment cannot reuse the authorization. Disabling
delegation stops new effects. Use the original publication evidence and
`autofix reconcile` for an uncertain send.

The exercise supplies synthetic owner, design and prior-qualification
records. It checks a missing opt-in, one generation, an already-correct
control, replay, inspection and revocation. It stops at the independent
publisher grant. Unit tests use a counting transport to cover a confirmed
receipt, a lost acknowledgement and later reads after disablement. None of
these results grants live publication authority or native approval.
