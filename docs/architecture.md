# Architecture

## Explicit Review routes

[ADR 0169](adr/0169-explicit-inference-routes.md) describes how each enabled
stage selects a provider and model. The [local CLI](explicit-llm-routing.md#openai-and-compatible-services-in-the-local-cli)
keeps `openai` and `openai-compatible` distinct while sharing the Chat
Completions adapter. The first-party selector fixes the destination. A
compatible route can bind a custom HTTPS endpoint in trusted policy.
The [hosted planner](explicit-llm-routing.md#choosing-a-chat-endpoint)
binds the selector, endpoint and credential reference before the runner
reads a key. The first-party and gateway credentials are separate. Native
Decision uses its own protocol. Both hosted Chat routes validate an explicit
normal stop, the exact requested model and bounded, consistent usage before
review text can enter verdict processing. Local compatibility mode permits
omitted metadata.

## Standalone architecture evidence

[ADR 0168](adr/0168-advisory-architecture-audit.md) isolates the opt-in audit from PR delivery. Its core maps immutable Git objects and approved scoped rules to advisory evidence. Manager owns scheduling, QA owns independent assurance and Code owns explicitly authorized candidate work.

[ADR 0177](adr/0177-offline-knowledge-snapshots.md) defines an optional local reader for independently granted knowledge projections. Native policy and verdicts remain under ReviewSensei's pinned-source audit.

[ADR 0179](adr/0179-opt-in-native-transport-intents.md) defines explicit local primary request admission, atomic native claims and usage reconciliation. The host owns credentials and effect recovery.

## Optional PR repair exchange

[ADR 0155](adr/0155-pr-autofix-exchange.md) proposes a direct,
[versioned exchange](autofix-exchange.md) with standalone CodeSensei.
Core owns closed documents and suggestion validation. A trusted adapter
owns live evidence, permission checks and the private seal. Code owns
the keyed operation and independent candidate materialization. Neither
a proposal nor a verification result can authorize a branch update or
native review. Ordinary review needs no coding runtime.

### PR repair admission

The [admission adapter](autofix-admission.md) reads GitHub without writing.
It reconstructs the native v6 review and exact active finding.
The core receives frozen scope,
live evidence identities and role configuration. It derives the request
key without an SDK, a GitHub token or a dependency on CodeSensei.

[ADR 0156](adr/0156-code-role-routing.md) keeps the optional Code route
independent of Review and Decision. Opting in activates checks of installed
capabilities and the operator grant for the selected profile. Ordinary
review skips these checks.

[ADR 0158](adr/0158-installed-autofix-preview.md) defines the private
[preview and inspection commands](autofix-preview.md). The operator keeps
one durable record per repository, PR, head and finding. Lost responses
lead to reads against that operation.

[ADR 0159](adr/0159-hosted-autofix-preview.md) reserves [autofix commands](autofix-hosted-ingress.md)
before conversation and review. An explicitly selected synthetic entrypoint
binds current admission to an [authenticated controller](autofix-host-runtime.md).

[ADR 0161](adr/0161-explicit-autofix-publication.md) separates a fresh
[human confirmation](autofix-publication.md) from the [independent publisher](autofix-publisher-control.md).
CodeSensei owns the conditional update. ReviewSensei stores its receipt.

[Proposed ADR 0160](adr/0160-autofix-status-observer.md) defines the
[observer](autofix-status.md). It reads the signed publisher
receipt, current PR, native reviews and required CI independently.

[ADR 0162](adr/0162-autofix-delegation.md) describes [delegated repair](autofix-delegation.md).
The hosted adapter binds a fresh human request to a prequalified scope,
checks the [owner decision](autofix-delegation-control.md) before each
effect, and shares the explicit publisher's operation record.

## Interrupted inventory reads

[ADR 0163](adr/0163-interrupted-inventory-recovery.md) proposes a narrow way to
verify the previous writer when a blob read stopped before planning.
The runner accounts for earlier results, confirms the original
action-required check and verifies zero calls for the interrupted
operation. The new head needs the coordinator's attestation of the
previous owner and a fresh check of the evidence under a new lease.
For a later review stored in parts, the runner checks the saved manifest
against that review's own plan and confirms the review and check receipts.
The original records remain the source for call accounting.
Ambiguous replies and read-only summaries never authorize publication.

## v6 GitHub review inputs

The [hosted v6 routing candidate](explicit-llm-routing.md#hosted-v6-candidate)
loads native policy, shared routes and registered stages from one trusted
revision. The workflow planner and runner use the same resolver. It admits
the complete set of roles before looking up a provider credential. The
workflow digest binds the revision and the resolved routes, including each
model, reasoning setting, capability catalog, endpoint, upstream and symbolic
key. Recovery includes those bindings in the configuration identity and
keeps the detached shadow study separate. Remote Decision uses its native
protocol with the same HTTPS origin and key as Review.
The signed channel and its permission matrix are unchanged.

With [delivery integrity](adr/0166-delivery-integrity-assessment.md) enabled,
the review envelope binds the contract, inventory, claims and independent
receipts. The runner compares a fresh observation with that digest before
reusing the verdict. Write reconciliation and call accounting remain separate
from this decision.

Proposed [ADR 0167](adr/0167-bounded-maintainer-state-records.md) describes
incremental maintainer command records under the PR marker ceiling. The
authenticated reader folds them with older cumulative snapshots, including
the full reasons. Decisions from absent historical records are unavailable.

The batch plan partitions reviewable hunks and fragments into provider batches.
It identifies unsupported text ranges separately on the PR. Each completed
batch records the primary IDs it reviewed. Approval uses the overall review
status and the inventory digest when checking a maintainer's coverage decision.

`review_sensei.primary_diff_planner` owns the pure deterministic diff-splitting
and batch-packing logic (unitization, source/test grouping, hunk subdivision,
patch rendering, rename alias discovery, and explicit uncovered-range mapping),
together with no-inference sizing in the stage renderer. The planners have
separate evidence contracts. `primary_diff_planner` partitions the PR diff,
`planning.plan_work` schedules intra-batch work, and `review_decision` groups
candidates. All use the selected adapter's encoder to measure requests.
`review_sensei.request_packing` binds the body and route before transport.
`review_sensei.sanitization` enforces local, offline, fail-closed
sanitize-and-continue pseudonymization (`sanitize_primary_request`,
`sanitize_decision_request`, `sanitize_autofix_context`), allowlisted
stage-input projection (`project_stage_input`), and closed
`sensei.review.stage-receipt/1.0` receipts (`build_stage_receipt`) before wire
encoding, cache-key calculation, and provider dispatch. Outer hosts (such as
Daybreak) may compose additional `LocalTextSanitizer` implementations via
`sanitization_scope`. See [ADR 0165](adr/0165-local-model-bound-sanitization.md).
A host may also bind an optional task-local structured privacy adapter. Request
packing measures its immutable projection, then the HTTP adapter independently
verifies the final body, destination, non-authentication headers and current
grant. [ADR 0178](adr/0178-opt-in-outbound-privacy.md)

`review-sensei-github` owns PR verification, trusted policy and inventory,
final host instructions, single-writer fencing, ledger persistence, restart
accounting and approval eligibility. [ADR 0147](adr/0147-serialized-review-request-admission.md)

A new packed v6 plan may carry an explicit primary call reserve. The
coordinator counts attempts across restarts and reports reserve use in the
Actions summary. The base allowance still determines Decision defaults.
See [ADR 0150](adr/0150-hosted-provider-call-reserve.md).

See [hosted discovery prior findings](shared-review-work.md#hosted-discovery-prior-findings)
for the scope used by sizing and dispatch.

The Python runner reads paginated evidence with the workflow credential and
reconstructs large diffs from immutable Git objects. The Cloudflare broker
applies its own request and response limits to its authority checks and writes.
Retain hunk coverage (ADR 0144).
Accounted partial batches save that coverage and their findings in the PR ledger.
Restart verifies both the plan and the core request before charging
the remaining hunks to an authorized window.
See [ADR 0144](adr/0144-github-governed-recovery.md) and [data handling](data-handling.md#storage-and-logging).

A hosted workspace projection records delivery separately from the current
ReviewSensei verdict. A matching intent and receipt, or a matching native
effect after a lost acknowledgment, can confirm a write. A comment, a finding
review, an approval receipt or saved check and review IDs alone cannot establish
current approval. Conflicting evidence holds for native reconciliation. Replay
inspects the confirmed effect. The native coordinator controls all writes.
After lease release, an opted-in runner reconstructs batch and finding
identities from authenticated PR comments. It compares the current review
and check with their separate receipts between two reads of the PR subject
and coordinator state. See the [operator procedure](approval-recovery.md#inspect-a-hosted-workspace).

## Quarantined review lineage

[ADR 0115](adr/archive/0115-quarantined-review-lineage.md) proposes an explicit isolated
successor for a recognized unresolved predecessor. The predecessor root, history,
uncertainty and accounting remain immutable evidence. The successor preserves all
historical assessment obligations and uses a genuinely new run's finite allowance;
individual authenticated decisions and normal current review gates are required
before approval. A closed complete census, exact owned-root fences and fresh scope
checks guard checkpoint and later startup writes.

The c7 body-limit contract also requires local reproduction of the complete
framing failure against authenticated original admission and immutable Git
context. Partial coverage and all raw candidates remain evidence. A separate
installed registration binds the complete original/refused execution census,
source/broker provenance and per-surface exposure. The literal-path contract
keeps its original complete-result predicate. Published-tail isolation carries
both publication origins independently; see [ADR 0116](adr/archive/0116-published-tail-quarantine.md).

Retain future storage; admit full native tails before effects. Unknown writes never refund. Guarded readers share a cold cursor.

Storage includes all future decision/archive carriers within256 parts/8 MiB.
Native admission covers fresh complete censuses, permanent old allocation and
positive update exposure, and the complete current transaction tail. Each later
transaction recertifies. Evidence and operation comments share one collection;
separate bounds cover reviews, inline replies/threads, checks and reactions.
Physical transport guards check every native mutation. Exhaustion stops before
effects with history intact. Fixed old reactions and old-head checks do not
enter current authority readers. Acyclic provenance hashes bind execution scope
first, then actual qualification bytes; neither hash supplies authority.

The shared guarded cursor covers cold bootstrap, operation reconciliation and
publication readback. Every new cursor starts cold. Bounded prefix counts
control retry size; complete freshly fetched JSON supplies evidence. The
certificate includes failed probes, encoded objects and response metadata within
ten physical requests. Conservative cold-reader certificates cover other surfaces.

A published review with unfinished cleanup/accounting reports
`published_terminal_pending`, `accounting_terminal:false`, and an operational
failure. The publication remains truthful; no terminal marker is invented.
Conflicting historical decisions preserve the prior immutable settlement and
report its actual action and actor. Same-action, same-actor repeats are explicit
idempotence; no receipt attributes an unrecorded action to a maintainer.

Quarantine registry: append-only, empty; workflow disabled until reviewed exact one-shot registration. Release grants no activation.

## Repository caller accounting and current Actions authority

One caller HTTP allowance: root api_request_limit (default 512). Only v3 purpose/source/repo/PR/head/run/attempt/job/workflow authority enables work. Successors prove cessation; uncertain/abandoned capacity stays charged. Archive predecessors unchanged: terminal or confirmed historical v2 receipt. Settle holds explicitly. Only exact results/proven pre-entry aborts close actions; unknown work stays pending. Historical readers require exact review/archive evidence, fresh authority and no writes. Finite operation/page limits can refuse with caller capacity unused.

The unconnected [observed ancestry reader](adr/archive/0127-observed-action-result-ancestry.md)
authenticates each linked archive and returned action result under the original
read allowance. Its bounded immutable output supplies no settlement, latest-root,
writer or recovery authority.

`review_run` and `action_run` own one lifecycle process across startup, review,
command/reply, publication and cleanup. `api_run_requests` charges immediately
before physical dispatch and persists owner-bound intent. `api_run_plan` allocates
finite work and protected confirmation/terminal capacity. Policy commit P and its
exact configuration bytes are distinct from reviewed base B and head.

Worker POSTs cost one caller request. Internal dispatches are observations;
Worker exchanges have independent 60-dispatch/25-second ceilings and bounded
upstream requests. Inference and checkout/install/artifact infrastructure have
separate limits. `run_authority` authenticates current bindings, and
`prior_rescan_publication` supplies historical evidence without write authority.
A media receipt alone does not provide typed terminal-result proof.
Offline historical packets require positive terminal-result authentication; absent producer/result proof never establishes settlement. Positive-cost continuation requires known sufficient original allowance; zero-request checks leave unavailable allowance unknown (ADR 0133).
See [ADR 0111](adr/archive/0111-caller-api-work-allowance.md).

## Default human inventory references

Schema 5 owned purpose-bound parts retain all admitted human instances, metadata and original indexes beyond legacy capacity. References grant no authority: require independent transaction, live repo/PR/base/head and numeric Bot. Inference/decisions/approval require fresh complete original prose/index; receipt metadata never grants decisions. Retain all approval/provider/blocker facts through resolution. Preflight future receipts/prose/frames. Only original live admission starts writes; intent precedes data. Unknown/incomplete writes hold without recreation. One original finite budget covers publication/reply broker, storage/readers/fences. Missing/conflicting evidence withholds decisions. Require reader-first rollout and trusted complete emission (ADR 0094).

Explicit rescan source admission is documented in ADR 0112 in the [ADR index](adr/README.md).

## Publication and recovery

On a definitive mint refusal, v6 retains the last issued owner's fence. Retry the unissued generation with a fresh fence. Uncertain mints require reconciliation and credential clearance.
The PR coordinator gives each reservation a new ID and lease epoch. It checks any predecessor comment against the issued owner's stored lease epoch and PR head. [ADR 0145](adr/0145-v6-one-writer-per-pr-coordinator.md)

Writers default to at most 64 findings; readers accept 250. Only trusted `github.publication_inventory: complete` enables larger emission after reader-first rollout. Preserve every identity/explanation within body/item/path/future-assessment bounds; refuse overflow without truncation. Exact replay verifies prose. Retain bound result bytes in owned PR comments before GitHub-ledger publication_pending/review/check writes despite routing/diagnostics. Never retain diffs/prompts/credentials or write when writes-disabled. Recovery binds exact trusted transaction/admission/acceptance. One budget covers reads/writes; unconfirmed writes need complete owned readback. Missing/conflicting parts refuse. Unbound gains no checkpoint authority. See ADR 0093.

The packaged v5 schema validates structure; explicit rescan uses the trusted reader
and one original command read allowance.

## G17 private recovery-store platform boundary

Optional original-context handoff requires POSIX ownership/mode enforcement; non-POSIX opt-in refuses before key access/storage, while unconfigured operation remains available. Require bounded reads, exact HMAC encoding and preservation of unauthenticated/malformed cache evidence during expiry pruning. No ACL qualification, writer authority, schema migration, budget expansion or historical settlement follows (ADR 0131; ADR 0135 stabilization addendum).
References: [ADR 0131](adr/archive/0131-provenance-retention-representability-and-capacity-envelope.md) and [ADR 0135 stabilization addendum](adr/archive/0135-branch-state-lifecycle.md#g17-private-store-stabilization-on-pr-451).

## One-shot typed review evidence (opt-in)

An independent local runner can select [one typed correctness
stage](protocol/review/v1/typed-cli.md) explicitly. Review owns typed
intake, exact original coverage and a separate deterministic verification
result. The trusted runner owns the build and Git pins, one-shot exit,
durable capture and replay. Neither the hosted worker nor the publication
path consumes these files. See [ADR 0039](adr/0039-verify-candidate-findings-before-publication.md).

The opt-in producer shares private exit, endpoint, validation and verifier
helpers inside the same core build. These are implementation details, not
Python extension points. The external interface consists of the documented
versioned files and the actual CLI exit.

## Explicit human file review (local, opt-in)

[Human file review](human-file-review.md) binds an owned exact result/root, complete inventory, regular base/head blobs and current authorized source. Hosted composition reads canonical retained state after broker authorization. V1 parts keep 32 files; groups keep 32 KiB and exact union coverage. Media keeps caller accounting and independent Worker check ceilings.
First-directory subtree proofs reduce shared-prefix reads; ADR 0103 describes capacity tradeoffs.
Broker failures use the closed diagnostic catalog.
Native media approval follows the review endpoint's HTTP 200 contract; audit
comments use HTTP 201. Existing owned readback and current snapshot fences
stay in place. Protocol failures expose fixed operation/status fields without raw bodies.
Fresh source, permission, root, request, thread, qualification and full PR facts gate approval. Current finding facts require an exact-result index and positive resolution proof; never infer resolution from false flags. Never complete AI coverage/result/baseline/cache or carry across heads. Unknown writes need exact owned readback; unproven entered actions refuse replay (Proposed ADR 0103; ADR 0077).

Reference: [Proposed ADR 0103](adr/archive/0103-bounded-hosted-media-confirmation.md); [ADR 0077](adr/archive/0077-explicit-human-file-review.md).

For the operational flows and separate analysis, persistence, reassessment and
approval bounds, see [Review pipelines and customization](review-pipelines.md).
That guide is a fixed snapshot of `a598d4a` (0.6.18), not a live mirror of this
architecture page. Refresh ownership and validation steps live in the guide itself.

## Stage budgets and work admission

[Proposed ADR 0171](adr/0171-explicit-stage-budgets.md) separates a
generation request from qualified context headroom and local response
accounting. Ordinary stage limits inherit field by field. The review tracker
carries the original deadline, actual call charges and unknown response
reservations across packed work. See [operational allowances](explicit-llm-routing.md#operational-allowances)
and [work planning](shared-review-work.md#planning-and-response-space).

## Provider wire encoding

[ADR 0175](adr/0175-standalone-native-cli-review.md) adds standalone native
CLI process bindings to the ReviewProvider seam. Existing review result
validators, local replay and work limits apply. Native launches are not
evidence of a measured upstream request or charge. Hosted/Decision parity
and live account isolation are separate qualifications.

Built-in LLM and Decision adapters expose a pure encoded request with the
effective route, model and exact UTF-8 POST body. The transport uses those bytes;
headers and credentials remain at the I/O boundary. This can be used to measure
a fully encoded body without making a provider call. It does not itself change
adapter budgets, retries or approval.

Unified primary discovery sizes complete encoded requests, including the
possible correction, and primes the same wire gate for primary diff and
follow-up context. Follow-up accepts separate approved relationships in
separate requests when needed; individual relationships keep their complete
evidence together. The hosted planner sizes required work first. It then
fits the optional PR inventory display into the measured room; that display
does not grant evidence access or count as reviewed coverage. This does not
yet unify the Decision or hosted ledger packing and accounting paths.

## Provider response completeness and capability identity

Qualified library capabilities bind the exact credential-free endpoint, model,
provider and `bounded-complete-text-v1` adapter contract. Shared discovery and
reassessment check that identity before planning and dispatch. Ollama advertises the contract only with explicit fixed-model `require_completion_metadata=True`: it requires normal completion, exact model and bounded integer token usage before returning text. Present incomplete, length-terminated or over-cap metadata also refuses in legacy mode; absent legacy metadata retains its prior disposition.
This change activates no qualified profile or workflow. Remote tokenizer mapping,
producer authority and full lifecycle qualification remain separate gates. See
[ADR 0075](adr/archive/0075-complete-provider-response-contract.md).

## Inactive comment intent proposals

The [comment proposal library](comment-intent-proposals.md) separates
closed-choice intent extraction from evidence assessment and action admission.
The core owns immutable comment/PR scope types, a provider-neutral
`DecisionProvider` protocol, strict response validation and pure proposals.
The GitHub adapter preserves literal command precedence. Authenticated source,
thread/finding identity, current snapshot, permissions, funding and ancestry are
host-owned facts; none can come from a model response.

The initial consumer supports one bounded unquoted English clause and abstains
on unsupported references, mixed clauses, conflicting stance/action choices
and common negated or conditional requests. Global claims carry whole-PR
scope; inline claims keep their exact root. Fix claims carry pending independent
criterion-bound current-head assessment obligations. Verification is separate.
Proposals always have `executable == False` and provide no assessed evidence,
complete coverage, finding disposition, provider grant or approval authority.

No caller, broker, command handler or live reply path invokes this library.
No provider adapter, selection, transport, automatic retry or fallback is enabled.
Future dispatch needs separate capability/privacy/budget admission, durable
attempt accounting, original-source action envelopes and installed caller/Worker
qualification. General finding assessment is also deferred. Existing commands,
review limits and historical accounting holds have their current semantics.
The linked proposal guide records the detailed contract and Proposed ADR 0121.

The batch proposal API adds a host-owned original-source item manifest,
individually attributable results and distinct source/item/request identities.
Bounded native question groups are prepared as data under one original shared
allowance. Item ambiguity, invalid groups and invalid shared identity have
separate outcomes; quotes and cross-item qualifications stay represented.
The linked proposal guide describes the supported grammar and inactive scope.

## npm launcher and standalone boundary (issue #103)

The npm surface is an adapter around the existing Python engine, not a second
implementation. packages/npm/cli/bin/review-sensei.js is the only package that exposes the review-sensei command; it selects one exact platform package, validates its fixed in-package payload, and forwards argv/process behavior. `review_sensei.cli:main` remains the only review engine. Native one-folder
bundles are produced by the pinned PyInstaller spec in
`packaging/standalone/`, with JSON defaults and `review-sensei` distribution
metadata collected for `--version` outside a Python checkout.

The supported target table is deliberately closed: macOS arm64/x64, glibc
Linux arm64/x64, and Windows x64. Package assembly and independent tarball
validation are confined to ignored build/dist staging. Release publication is
version-serialized and platform-first through npm Trusted Publishing, with
launcher-last after exact registry version/integrity readback; PyPI remains an
independent lane. A partial or compromised release is handled version-forward, never by moving a tag or replacing a tarball (ADR 0031).

Reference: [ADR 0031](adr/0031-npm-launcher-and-standalone-platform-packages.md).

## Boundary map

```text
trusted target/base checkout
     |                    |                        |
     v                    v                        v
LearningStore    RepositoryContextStore    SymbolAwareContextSelector
     |                    |                        |
     +------> ReviewLensContext          SourceContextSelection
                    |                        |
                    +----------- ReviewRequest <--+
                    |
trusted category files --> ReviewCategoryCatalog
                    |          |
trusted stage files --> Stage category ids
                               |
diff changed paths --> active lens selection
                               |
                               v
                         ReviewRequest
                               |
                               v
                                ReviewService
                                        |
                                        v
                           single-pass prompt renderer
                                        |
                                        v
                              ReviewProvider protocol
                                  |           |
                                  v           v
                    OllamaProvider    OpenAICompatibleProvider
                                  |           |
                                  +-----------+
                                              |
                                              v
                         validated ReviewResult

(fixture adapter: test-only seam, omitted from production map)
                           |                   |
                           v                   v
          prepare_publishable_review   learning proposals ----> GitHub learning PR
                           |
                           v
              confirmed findings, or identified legacy comments
                           |
                           v
                    GitHub or other publisher adapters
                           |
                           v
                      structured RunOutcome

ReviewRequest ----> ReviewConcurrencyPlan ----> host scheduler
ReviewService.run ----> ResourceBudget admission ----> RunOutcome
ReviewConvergencePolicy ----> evaluate_blocker_admission / admit_review_result
                               (legacy: ADR 0032 events; operator modes: publication)
SessionLedger --------------> local JSON / GitHub issue-comment adapters
                               (C3 counters; C5 will enforce)
ReviewBaseline -------------> IncrementalReviewPlan + late classification
                               (C4 verification scope; C2 admits)
```

ReviewService.run emits versioned RunOutcome. Hard budgets cap provider calls, transport retries, prompt/output bytes and elapsed time. Primary review allows up to three structural corrections. Transport retries have a separate limit. Opt-in RecoveryArtifact republishes validated results without models or trusted learnings/configuration changes (ADR 0043).

Reference: [ADR 0043](adr/archive/0043-structured-run-outcomes-budgets-and-publication-recovery.md).

An operator-ledger analysis checkpoint commits the logical review round before
GitHub publication. An identical retry whose publication is pending or failed
reports `publication_recovery_required` without another provider call or ledger
charge. It requires the original validated result and trusted admission contexts;
ledger baseline/digests cannot reconstruct them. Reusable runners publish new or independently validated retained results. Opt-in publication-failure diagnostics retain reviewed diff and trusted configuration/admission contexts up to 7 days, disabled by `artifacts: none`. Local analysis-only duplicates remain unchanged. PR223 amendment to
[ADR 0052](adr/archive/0052-logical-review-transaction-across-analysis-and-publication.md).

Opt-in recovery binds original trusted policy, exact base/head diff and authenticated prior baseline. Configuration/evidence/policy/reservation must match committed transaction. Missing admission/ordinary retries refuse. Both lanes skip provider credentials/inference; retain one read budget, broker/accepted-result/ledger/head guards and writer slot.
See [ADR 0097](adr/archive/0097-explicit-trusted-publication-recovery.md).

The review service owns the business invariants. Provider adapters own protocol,
authentication, timeout, and response-envelope details. Publishers own GitHub
API authentication and comment/review delivery. prepare_publishable_review sits between a validated ReviewResult and any publisher: legacy keeps single-pass comments and identifies them; confirmed publishes only candidates whose evidence exists in the exact reviewed snapshot. Unverified candidates never become findings, and incomplete verification cannot be treated as a clean review. Candidate text and snapshot contents remain untrusted data.

The versioned synthetic corpus flows through a bounded, provider-neutral
evaluation loader and FixtureProvider into the unchanged ReviewService. Reports retain only aggregate, non-monetary metrics. Live endpoints are
authority-gated by the CLI; CI uses fixture mode.

## Scoped retained-state qualification

G12 capacity is not executable recovery evidence. The ADR 0131 qualifier reopens an existing local session in a fresh interpreter and authenticates its disposition snapshot graph via production readers. Its receipt reports only exercised components and physical read counts. Missing artifacts stay unqualified; never synthesize original context. Native-effect/inference replay counts stay unknown. Matching roots/capacity do not qualify result/archive/context recovery, terminal closure or historical settlement.

Snapshot previews use only the ledger-owned snapshot_preview_parts cached-graph capability, not concrete cache attributes/filesystem paths. Explicit hydrate_snapshot_preview charges production v1/v2 reads before pure preview; unavailable cached evidence refuses without hidden I/O. Preserve ADR 0131 detached-proof and conservative post-hydration read-allowance contracts.

## Quality and supply-chain boundary

Deterministic, provider-independent CI gates Ruff format/lint, mypy, compileall, branch coverage, 3 packaged Draft 2020-12 contracts and immutable Action pins. Build both distributions/SHA-256s; run unpacked-sdist dist-safe/downstream against installed wheels outside checkout. CodeQL Python/JS/TS findings use deterministic SARIF. Checkout-only scripts/.github/packages/deploy tests stay in compatibility/quality jobs. All workflow permissions default to
`contents: read`, and the `required-checks` aggregate publishes the stable
`Required checks` status used by branch protection. The optional downstream
canary workflow is operator-gated and is excluded from that aggregate.

The source repository requests job retries after approval from a trusted
default-branch workflow. A same-repository PR can target any branch. The
requester and pinned runner independently verify the PR number, head commit,
base branch name, base commit and App verdict. Neither grants approval or
edits the App check. See ADR 0151 in the [ADR index](adr/README.md).

The public JSON schemas are structural contracts only. They reject malformed
shapes and unknown fields, but runtime loaders (`ReviewCategory`, `Stage`, and
`LearningEntry`) remain the semantic authority for path safety, placeholder
allowlists, cross-file references, and bounded values. Schema documents,
workflow text, diffs, comments, and model output remain untrusted input. CI tool
versions are direct, exact pins in `requirements/ci.txt`; the packaged runtime
depends on the pinned-compatible `jsonschema` library for public contract
validation. `review-sensei-github` depends on `cryptography` for GitHub App JWT
signing and OIDC verification.

The shared `validation.py` module owns the provider-neutral untrusted-input
boundary. Its frozen `ReviewLimits` profile defaults to 1,048,576 bytes/50,000
lines/500 files/5,000 hunks per diff, 4,194,304-byte prompts, 1,048,576-byte
provider responses, and 2,097,152-byte publisher results, with independent
metadata, learning, category, context, summary, comment, proposal, and line
number ceilings documented in the README and ADR 0007. Profiles can only move downward. Canonical NFC UTF-8 repository paths and strict Git C-quoted paths are
validated once and reused by models, stages, and diff analysis; no path is
silently normalized. The CLI reads at most the diff ceiling plus one byte, and
each provider adapter owns an equivalent bounded transport read.

## Webhook receipt and lifecycle completion

Prospective ADR 0136 routing separates verified receipt, accepted operations and native completion. Record delivery observations only after successful route construction; seen IDs never suppress unadmitted work. Reinspect current authenticated lifecycle state and accepted-operation history: reuse terminal work; hold pending/uncertain work without new inference/funding. InMemoryDeliveryLedger observations are verifier-process-local (default 10,000 entries; oldest evicted; lost on restart). DeliveryLedger permits alternate adapters, not completed-work authority or new durability requirements. This cache is not durable operation authority: downstream admission, accounting and writer fences remain required. Legacy installation/setup verification retains its deduplication contract.


Reference: [ADR 0136](adr/0136-event-routing-convergence-and-queue-boundaries.md).

## Portable workflow boundary

src/review_sensei/workflow.py owns portable manual GitHub Actions. Before git it validates untrusted base_ref/head_ref/head_repository/review_sensei_version/diff limits. It fetches explicit refs with list argv, resolves verified base/head commit OIDs, checks merge base and writes bounded triple-dot diffs without head checkout/execution. Installed `review-sensei prepare-diff` exposes it without consumer Code Sensei source.

Generated-mirror verification pins the generator and its repository dependencies
to the trusted policy commit. A local, digest-pinned Linux container receives
declared canonical data and generates fresh scratch outputs for the base, head
and synthetic merge. A missing prerequisite withholds the attestation and
leaves the files in ordinary review. See [ADR 0164](adr/0164-generated-mirror-isolation.md).

The generated caller is a read-only bootstrap, granting only `contents: read`, `pull-requests: read`, `issues: read` and `id-token: write`. It routes only on event shape and sends event context to the configured public reusable tag. Backend, model, endpoint, credential reference, runner and GitHub policy come only from its resolved trusted configuration commit, never caller inputs. The reusable workflow resolves one plan from the package, then runs the backend on the runner kind that plan requires: cloud backends on GitHub-hosted compute, local backends on the operator's self-hosted runner (labelled ollama in the example), which must have Ollama and the selected model provisioned before dispatch. Provider egress is explicit
opt-in through the canonical `inference.backend` field (or the optional
`REVIEWSENSEI_PROVIDER` Actions variable); the local backend uses
`http://127.0.0.1:11434/api` with no API key, cloud backends use their fixed
allowlisted endpoints and require the matching repository secret. The workflow
does not accept an arbitrary provider URL input, so a dispatch-supplied URL
cannot redirect the provider credential. The workflow installs the exact
requested `review-sensei==X.Y.Z` package from PyPI into a separate
`RUNNER_TEMP` virtual environment. When that exact distribution is
unavailable, it installs the same version from the executing workflow commit
SHA in the public GitHub repository; other PyPI failures remain fatal. The
install step verifies the package metadata and dependency set before review.

[Proposed ADR 0157](adr/0157-hosted-decision-role-isolation.md) separates
offline role inspection from live v6 admission. The planner resolves credential
names without reading their values. Live remote Decision still requires the
Review credential on the same HTTPS origin. The isolated inspection command
cannot grant access or produce workflow outputs.

## GitHub App setup migration boundary

The installation bootstrap is a narrow deployment adapter, not a repository
configuration owner. Generated setup files carry a `ReviewSensei setup version`
marker. Before creating a setup PR, the Cloudflare Worker or Python adapter reads only the 3 known generated paths from the trusted default branch, with a 128 KiB per-file limit and strict UTF-8 decoding. Older
generated files, partial current setups, byte-exact managed v3 workflows, and
managed v4 workflows following another valid public tag produce a reviewable
migration PR; all current files are a no-op. A custom, malformed,
or future-version file produces a no-write result so repository-owned workflow
content is not overwritten. The migration branch is created once per base and tag (`review-sensei/setup-v5-<base12>-<tag>`), is reusable only when its parent is the named base SHA, its author is the ReviewSensei App, its content is exactly current, and its comparison changes generated paths only, and is never force-moved; it changes no path outside the generated set, preserving learnings, secrets, existing variables, and unrelated repository files. See ADR
0021.

Public JSON documents are versioned under `src/review_sensei/schemas/` with v1
`$id` values. The `review_sensei.schemas` module and
`scripts/validate_public_schemas.py` validate packaged defaults, examples, and
golden fixtures against those schemas before publication. Public schemas,
stable error categories, provider transient metadata, CLI flags, and
compatibility guarantees are documented in `docs/public-contracts.md` and ADR
0009.

Proposal aggregate sizing uses the compact UTF-8 serialization of the complete
proposal array, including its brackets and separators, so the publisher-facing
bound is deterministic across stages.

## Selected design

The project considered two approaches:

1. Put Ollama calls, GitHub event handling, prompt construction, and comment
   posting in one workflow or server module.
2. Keep a provider-neutral review service behind a small provider protocol, then
   add Ollama and GitHub as replaceable adapters.

ReviewSensei uses the second approach. It keeps model changes local, makes the
review rules testable without network access, prevents GitHub credentials from
becoming part of the core, and lets a future provider or publisher reuse the
same validated result.

## Domain contracts

- ReviewRequest contains a unified diff and optional repository metadata.
- ReviewRequest.learnings contains approved LearningEntry values from the target branch/commit only. Optional lifecycle metadata cannot relax this boundary: retired/superseded entries and finding feedback never enter prompts. LearningStore.selection_digest is the canonical SHA-256 of review-time selection used by incremental cache keys; its scope-agnostic primitive learning_digest hashes exactly the supplied entries.
- `review-sensei learnings diagnose` reports stale, conflicting, missing superseder, and supersession-cycle signals for a human decision and never mutates approved files.
- ReviewRequest.active_category_ids records the configured lenses whose applies_to patterns match the changed paths. The default pattern is `**`; `*` matches within one segment and `**` spans zero or more segments.
- ReviewRequest.lens_contexts contains the approved learnings and bounded ReviewDocument values selected for each active lens.
- RepositoryContextStore resolves only explicitly configured sources inside a trusted target/base checkout. It never defaults to scanning the process's working directory.
- ProviderRequest is the provider-facing prompt contract.
- ProviderResponse normalizes provider text without retaining raw request context.
  OpenRouter separates requested model, observed model/upstream and reported fingerprint. Optional ProviderTokenUsage has only 3 bounded reported counters; invalid optional metadata stays unknown. Aggregate only counters every attempt reports; failures/cancellation are attempted work. Retain full bounded family/variant/region/tier prefixes through canonical YAML/resolver/CLI/hosted plan; published mappings require the same upstream family. Trusted ProviderSettings forbids ambient policy replacement; named profiles retain exact binding; prefixes enter policy digests. DeepSeek/Morph evidence eligibility is not qualification/approval (proposed ADR 0081).

Live quality and exact fixture conformance differ. Bounded controls keep complete fixture inventory/identity and unchanged thresholds; promotion verifies both and all attempted live work. Exclude fixture usage; recall counts misses. Old unbound reports parse but cannot newly authorize support. Composite controls reject missing live engine/prompt identity with bounded diagnostics. Strict adapter OpenRouter endpoint-metadata allowlisting precedes live dispatch/report construction (proposed ADR 0082).
- Stage declares one provider invocation, its expected output sections, optional structured ReviewCategory values, and an optional canonical provider_profile. Per-stage profiles cannot expand a local/private run onto a remote endpoint.
- ReviewCategory defines stable lowercase id, human-readable title, one or more concrete focus items, path applicability and optional learning/document selectors. Serialize active categories into `{review_categories}` without rescanning inserted diff/instructions for template placeholders.
- ReviewCategoryCatalog owns reusable category identity and resolves the category_ids declared by stages. Unknown and duplicate ids fail before a provider request.
- ReviewResult is the publisher-facing, validated result.
- `ReviewResult.to_dict()` produces a v1 review-result document validated by the packaged JSON Schema.
- Optional ReviewComment.blocking/severity/fix_effort/category are independent. Explicit blocking controls approval; if absent, only case-insensitive critical/high severity blocks. Missing, lower or legacy free-form severity is non-blocking. Severity denotes impact, fix_effort remediation scope; existing category id alone identifies the originating lens.
- Provider-neutral presentation renders available inline classification labels and deterministic summary counts for blocking/severity/lens/quick-win, using approval's effective merge-impact classification. Render wholly legacy results unchanged.
- Classification labels are bounded printable provider text. GitHub validates overview against max_summary_bytes; formatted review text gets overview allowance plus admitted finding prose, capped by the host-body ceiling. Validate each formatted inline body against max_comment_body_bytes and the complete framed review against the 65,536-byte transport ceiling before posting.
- ReviewResult.learning_proposals contains unapproved durable-context proposals. The core never writes them to a repository.
- ReviewConcurrencyPlan defines two host-enforced repository/PR-keyed scopes: latest-wins workflow and non-cancelling single-slot provider groups. Different PRs can run independently. Non-review triggers get an isolated workflow group, no provider slot. Optional ProviderAdmission enforces one group in-process for tests/local hosts, with bounded waiters and lease release. GitHub-hosted runs instead use reusable workflow concurrency groups.
- Every validated aggregate emits ReviewResult.coverage_mode: full, incremental or fallback-full. Incremental reviews caller-supplied changed paths plus related dependency paths. Incompatible base/learnings/model/configuration, missing cache or incomplete related context triggers a full bounded review.
  `ReviewService.context_cache_key()` binds effective default and per-stage
  provider/model selection in a domain-separated digest; unknown models disable
  reuse, and legacy unbound keys require full bounded fallback (ADR 0042).
  Every admitted fallback preserves prior concern accounting: omitted, downgraded or ambiguously rediscovered concerns remain uncertain, make the review partial and retain the prior durable baseline until resolved.
- ReviewResult.finding_lifecycles records stable fingerprints and states (new, still-present, fixed, outdated, uncertain). A later pass that omits a finding does not mark it fixed. Exact `(path, line, body)` duplicates remain first-wins.
- Optional ReviewComment.symbol, defect_kind, and evidence_id feed the fingerprint. Line number, category, and exact prose are not the identity; an absent defect_kind buckets under the canonical unknown kind.
- ReviewContextCache is an optional in-memory, repository/PR-scoped metadata adapter. It is not a hosted service and never stores prompts or raw provider responses.
- GitHub publishes one review per exact head with fingerprinted v2 finding markers, never a second ReviewSensei thread for a published fingerprint. Before any inline-finding write, all coverage modes (including full) read existing markers in one bounded GraphQL review-thread sweep. Preserve human comments/resolutions.
- ReviewResult.coverage is an optional additive v1 object, always emitted by ReviewService. Legacy absence means unknown coverage, prohibiting auto-approval. Each enumerated changed path has exactly one outcome: reviewed, partially-reviewed, excluded-by-policy, unsupported or budget-exhausted.
- Review raw hunks for Cargo.lock and named npm lockfiles. Only npm gets optional bounded member evidence (exact record SHA-256, supplied-diff hunk index, original side/line). Evidence never replaces source or certifies package identity, format version, graph completeness or registry contents. Other recognized locks yield unsupported / lockfile-format. Generated non-lockfiles stay excluded. Check completeness before lifecycle resolution or caching complete passes. Never silently resolve unreviewed paths. With no review stage, filtered or summary-only runs report unsupported / no-review-stage. Chunking alone never validates evidence.
- ReviewComment must use a repository-relative path. Right-side comments require a positive new-file line; left-side comments require a deleted old-file line; file-level comments omit line.
- ReviewComment and ReviewResult reject bodies, lines, counts, proposals, and serialized output above the selected ReviewLimits profile. Exact `(path, line, side, body)` duplicates are deduplicated first-wins in stable stage order, while distinct bodies remain separate.
- By default, every comment must target a validated left-side, right-side, or file-level location in the exact reviewed snapshot. Unrepresentable locations are retained rather than dropped.
- When a stage declares categories, any category supplied on its comments must match one of that stage's ids. A category remains optional so providers that omit classification do not invalidate an otherwise actionable finding.
- Learning scopes are repository-relative path patterns and are selected before prompt construction.
- Lens documents include repository-relative path and SHA-256 provenance. They are reference data, not instructions, and are serialized under the owning lens through `{review_context}`.

## Review stage configuration

Category files contain one `ReviewCategory` each and are indexed by stable id in
a `ReviewCategoryCatalog`. Stage files are sorted by filename and executed in
that order. Each stage contains a `name`, an `outputs` array, a
`prompt_template`, and either `category_ids` resolved from a supplied catalog or
an inline categories array. A stage cannot combine both forms. Reusing an id in multiple stages is allowed only when its title and focus items are identical, keeping the aggregated result vocabulary unambiguous.

The category block is configuration, not provider output. A stage with categories must include `{review_categories}` in its template so focus data cannot be configured but silently omitted from the model prompt. A stage whose categories request supplemental context must also include `{review_context}`.
Template placeholder names are allowlisted, and replacement occurs in one regex
pass so tokens embedded in untrusted diffs, learnings, documents, or
instructions remain literal.

applies_to defaults to the whole diff. CLI applicability covers deleted paths and both rename sides independently of inline locations. Active lenses select approved learning categories and optional/required repository sources: files or directories with filters. `--context-root` falls back to trusted `--learning-root`, never the ambient directory. The packaged architecture lens selects conventional sources; other lenses need configuration.

Select documents jointly across active lenses; deduplicate paths. Global limits remain 64 documents, 128 KiB per supplied document and 512 KiB unique supplied content. Reserve present explicit files, every required-source match and applicable AGENTS.md within declared sources in full; mandatory overflow fails before provider invocation. Rank optional directory documents by references to each lens's changed paths and changed file-stem overlap in document paths/headings/text; break ties by canonical path. Fitting foundational documents remain eligible without lexical matches. No implicit repository scan or category override is required.

Optional documents may use bounded verbatim line excerpts carrying source/payload digests, original line ranges, method/version and loss warnings. Extraction makes no provider calls and cannot prove omitted requirements absent. Bound discovery, inspection and extraction separately. Selection metadata enters lens prompts/cache identity; stderr reports loss counts. `--context-selection-output PATH` emits bounded paths/provenance, not text. Context counts do not determine source coverage/approval. See ADR 0058.

Symbol-aware source selection is a separate opt-in policy
(SymbolAwareContextPolicy, `--enable-symbol-context`). Disabled by default, it never expands trusted context. When enabled, SymbolAwareContextSelector reads only the trusted-base snapshot identified by `--base-sha`. Head source
remains the untrusted diff. The documented language set is Python with
deterministic AST parsing; JavaScript/TypeScript receive a bounded fallback
and an explicit unsupported-language outcome. Selection is static: files are never executed. Exhausted budgets fail closed; other incomplete coverage is
recorded on the review result as `source_context` without changing GitHub
write, egress, or approval defaults. Bounded relationship expansion reports directory-truncated or relations-truncated so a capped graph cannot be read as a complete one, and only Python sources count toward the caller-directory cap. Default enablement requires evaluation under issue #33.

Custom stage/category directories are operator-selected configuration. They must come from a trusted checkout or deployment bundle, not pull-request head. Loaders reject empty directories, symlinked or non-regular JSON files,
duplicate stage names or category ids, unknown category references, oversized
files, excessive file counts, malformed categories, unknown configuration
fields, and unknown template placeholders before any provider request is made.

Context loader rejects traversal, symlinks, secret-like names, unsupported text formats, unreadable or empty files, excessive file counts, and per-file or aggregate size violations; selection and serialization are deterministic.

## Failure behavior

Fresh ordinary publication can enter normal terminal accounting after an original
confirmed check rejection, separately from successful gate publication. The
invocation-private proof binds the original debit, response, source transaction,
approval decision and completed cleanup. An unsuccessful check stays visible and
the workflow exits 1. Unknown effects and historical transactions are outside
this proof; existing funding, deadline and terminal guards remain in force. See
[ADR 0130](adr/archive/0130-known-check-rejection-accounting.md).

Hosted lifecycle entry points emit a bounded versioned stderr observation from
existing in-memory facts, independently of optional artifacts. Requested,
bootstrap-observed, admitted, frozen transaction and predecessor scopes remain
separate; missing values stay unknown. No authority path consumes the collector.
It performs no additional requests, writes or retries and cannot close accounting
or grant approval. Rendering/sink failure preserves the original exit. See
[the lifecycle guide](review-lifecycle-diagnostics.md) and
[ADR 0123](adr/archive/0123-review-lifecycle-diagnostics.md).

- Provider transport or envelope failures raise ProviderError.
- Repairable primary output can receive up to three sanitized corrections. Each attempt is independently validated. Rejected output is discarded and an invalid fourth response leaves that work incomplete.
- Provider transport failures, oversized responses, invalid provider protocol objects, prompt-limit failures, and aggregate result-limit failures are not retried by the structured-output recovery policy.
- Empty or malformed stage pipelines raise ReviewInputError before a provider is called.
- A model-supplied comment category outside a stage's declared ids raises ReviewFormatError.
- Omit structurally valid inline comments targeting unchanged/deleted lines with sanitized diagnostics; valid comments and summary remain publication-eligible. Before any write, the publisher revalidates every retained location against the exact diff, failing closed.

- Invalid, oversized, duplicate, retired, or out-of-repository learning files are rejected or excluded before prompt construction.
- Missing required lens sources, unsafe paths, symlinks, secret-like files, and oversized document context raise ContextLoadError before provider use.
- Reject invalid concurrency identities before hosts use group keys. Core creates no cross-process locks or persistent queues. Optional ProviderAdmission supplies in-process leases; GitHub-hosted runs use workflow groups. Admission/cancellation logs contain metadata only, excluding prompts, diffs and source.
- Error messages avoid including prompts, diffs, API keys, or provider bodies.
- Expected failures from the bounded path, diff, request, transport, and result seams are static/sanitized and do not include supplied secret markers.

## Review admission without a PR-wide count

No automatic-review allowance exists: legitimate changed-head updates remain reviewable regardless of prior rounds. No workflow pre-check, grant or `--rounds` request extends/refuses such allowance. The reusable runner (review-sensei-run.yml) starts the review CLI directly. Package admission still runs immediately before inference via the durable ledger (session.prepare_session_round); publication identity/authorization are rechecked at write time. Only live conditions, not lifetime counts, refuse rounds: operator pause, no-progress verdict or per-head failed-attempt retry bound. Ledger completed_initial_reviews/completed_verification_rounds are storage-bounded diagnostic history, never admission inputs.

## Future extension points

- Additional model adapters register with `ProviderRegistry`.
- A GitHub publisher can consume `ReviewResult`, reuse the GitHub App auth
  adapter in `src/review_sensei/hosting/github/`, and implement review creation,
  thread replies, and idempotency.
- The GitHub learning publisher emits validated learning_proposals as one ReviewSensei-owned draft PR per source PR, using content-addressed files, stable source-PR branch/marker, hash-bound commit provenance, latest-default-head rereads and non-force refreshes. Merged generations start fresh, omitting files byte-identical on the latest base. Closed, deleted, manually edited, fork-owned or ambiguous artifacts fail closed. Only merged learning files enter later reviews.
- A workflow or queue adapter can enforce `ReviewService.concurrency_plan()`
  without adding GitHub or provider-specific dependencies to the review engine.

## Open-source integration

The open-source package/CLI is primary. Repositories run it in GitHub Actions: check out trusted base; fetch head only to compute a bounded diff via `review-sensei prepare-diff`; install the exact requested PyPI package, falling back only on package-not-found to the public repository at the executing workflow SHA; run provider; upload validated result and installed version. Other PyPI failures are fatal. No hosted backend, GitHub App installation token, durable queue, database or deployment infra is required. Default local Ollama does not export private source.

Optional GitHub App identity: a GitHub App registration can provide ReviewSensei
branding, name, and icon. If App-identity comments or reviews are needed, the
App can use JWT and installation-token authentication as a narrow transport
concern. That authentication work belongs outside the provider-neutral review
core and is implemented under `src/review_sensei/hosting/github/` with
registration, key-rotation, and revocation guidance in
[`docs/github-app-auth.md`](github-app-auth.md). It is not a hosted review
service. The default manual workflow does not post comments and does not
require an App.

Installation-time setup bootstrap is also outside the review core. When an App
installation is created or repositories are added, the webhook/setup boundary
verifies webhook signatures, deduplicates deliveries, and opens a reviewable
setup pull request per newly selected repository. The setup service never includes secrets, private keys, installation tokens, raw webhook bodies, authorization headers, or GitHub API bodies in generated files or PR bodies. It creates the generated files and no repository variables at all; the only two product overrides are the optional REVIEWSENSEI_PROVIDER and REVIEWSENSEI_MODEL Actions variables, and OLLAMA_API_KEY remains a user-managed secret.
The generated manual cleanup workflow can open a PR deleting the setup files,
but the App cannot do that automatically after uninstall because its token is
revoked.
See [`docs/github-app-registration.md`](github-app-registration.md) and ADR
0014.

An optional Cloudflare deployment package under `deploy/cloudflare/` supplies a
live ingress for that narrow setup boundary without turning ReviewSensei into a
hosted review engine. The Worker applies a bounded Web Crypto HMAC gate and payload validation, then a single named SQLite-backed Durable Object stores only delivery identity, digest, state, and a short lease. The same Worker uses
Web Crypto RS256 signing, installation-scoped GitHub tokens, and bounded REST
calls to create idempotent setup pull requests and defaults. No raw body, token,
key, diff, or provider output is persisted. The package does not use Cloudflare
Containers, so this deployment path is compatible with the Workers Free plan.
See [`deploy/cloudflare/README.md`](../deploy/cloudflare/README.md) and ADR
0020.

## Release engineering boundary

The distributable package is a separate, operator-owned boundary around the
provider-neutral review engine. pyproject.toml is the single package metadata source; setup.py is retained only as a metadata-free compatibility shim for legacy tooling. MANIFEST.in controls source-distribution documentation and
example inclusion, while setuptools package-data rules carry the packaged
default stage/category JSON into wheels.

`.github/workflows/release.yml` is a tag-driven Python/package release workflow,
not runtime application code. It validates a `vX.Y.Z` tag against package
metadata and the changelog, builds and inspects the sdist/wheel before any
external write, and uses a dedicated PyPI environment with GitHub OIDC Trusted
Publishing rather than a long-lived upload token. The build also emits
checksums, an SBOM, and GitHub artifact attestations before the publish and
GitHub-release jobs attach the immutable assets. Workflow permissions are
scoped per job and third-party actions are pinned to full commit SHAs. Active
workflow jobs use GitHub-hosted runners, including the full cross-platform
compatibility matrix.

Release Marshal is the existing preparation workflow and dedicated signer,
not a new service or dispatcher. Its App-token signed `vX.Y.Z` push fans out
`release.yml` (Python) and `publish-npm.yml` (npm), each at the immutable signed
source. Both verify their preparation receipt, exact source and unique original run.
Marshal and Python require all exact-main Python/platform CI jobs. The npm lane
requires full CI, including native and installed launcher checks, and validates
its six source manifests and public registry receipts. The owner’s pre-move v5
gate checks both PyPI publications and the four installed Python receipts.
The default-branch manual npm publisher is retired for future releases.

npm keeps native builds/smoke tests, exact same-run artifact ID/digest,
source metadata and tarball attestations, signed source/ref/workflow and exact
original build invocation, protected approval, platform-first publication,
bounded registry readback and clean consumer verification. It verifies the
matching reviewed public Python release through authenticated metadata. Artifact selection
binds the original run. Both channels record separate authenticated job/artifact
result receipts. The Python publisher and build-attestation workflow identity
remain `release.yml`; hosted identity/versioning remain independent. Moving
npm publication to a different publisher identity requires separately authorized
owner verification of the affected Trusted Publishers before migration. Normal
releases keep the established repository/workflow/environment policy and require
no local npm account login or registration lookup; actual Actions OIDC publication
still requires registry authorization. Optional account audits are explicitly
requested operations outside Marshal. This policy changes no persistent trust,
credentials or environment policy (ADR 0143). Old immutable sources keep their
original workflow. npm publication follows successful Python finalization;
the two build graphs and run/retry lifecycles stay independent. An early npm
publisher holds until the public release is ready, then uses its original
bundle on retry. Public release metadata fits the existing Contents read grant;
draft visibility and Contents write are unnecessary. See
[ADR 0100](adr/archive/0100-independent-release-channel-runs.md).

Release helpers expose fixed internal phase/outcome/timing observations without
raw exceptions or remote response bodies. Bounded numeric command/HTTP statuses
help separate source, artifact, API and Python-publication holds. These records
grant no authority and change no publication predicate or recovery behavior;
see the safe-diagnostics amendment in [ADR 0069](adr/archive/0069-verified-draft-github-release.md).

For future signed releases containing this policy, npm channel completion also
depends on a separate five-target registry-installed consumer matrix after
publication. Signed qualifier outputs bind its exact version/source. Fresh
prefixes, caches and npm configurations isolate installation; the installed
native launcher executes credential-free fixture and exit-code checks without
a Python fallback. All five latest verification jobs participate in channel
acceptance. A verification failure leaves published packages immutable and the
channel incomplete; recovery retries verification in its original run. See
[Proposed ADR 0104](adr/archive/0104-published-npm-consumer-verification.md).

For the next release, Python/docs builds produce the verified GitHub draft
without waiting for native/npm assembly; PyPI approval and publication release
that draft independently of npm. Major-channel admission verifies both engine
and hosted PyPI wheel/sdist publication attestations against signed immutable
source, publisher run/attempt and protected environments.
Retain signed engine provenance, installed-CLI/downstream tests and workflow drain.
npm remains an independently attested native-binary
distribution with its own protected approval and integrity readback. Both
complete successful channel runs at the same signed tag/source remain a Pages
condition, outside v5 admission. See
[ADR 0095](adr/archive/0095-pypi-qualified-major-channel.md).

Publisher aliases require original run/source/ref/runner/complete-step equality. Missing/ambiguous facts or newer distinct executions block qualification.
The current API attempt and original publishing attempt are separate receipt
identities. Validation code comes from the recorded protected default-branch
commit; the signed release source supplies the frozen workflow and manifest data.

Release operations, PyPI registration, signed-tag ownership, verification, rollback/yank, and compromised-release response are documented in docs/releasing.md.
The workflow cannot reserve the PyPI project or decide whether a maintainer should publish; those are explicit external operations.

Release Marshal keeps authored changelog notes when supplied and otherwise
generates escaped commit-title notes from the exact first-parent range since the
previous version's signed annotated tag. Notes, version metadata and generated
docs share the existing allowlisted direct App commit and receipt digest. Exact
prepared-source CI still precedes signing and owner publisher approval. See
[ADR 0071](adr/archive/0071-generated-release-notes.md).

Supported release combinations are bound by a versioned compatibility
manifest: workflow commit, Python distribution digest, npm artifact digests,
public schema version, and Worker identity. Build output is valid only when every named artifact is present with an exact SHA-256 digest and an explicit trusted provenance mechanism. Missing or extra artifacts fail closed. The PyPI-primary and executing-commit install paths prove that identity in review_sensei.release_manifest; live disposable-repository canary and v5 tag movement remain operator-only (ADR 0038).

Reference: [ADR 0038](adr/archive/0038-release-compatibility-manifest.md).

## Public landing-page analytics boundary

`docs/site/index.html` is a static GitHub Pages artifact. The Google Tag
Manager bootstrap for container `GTM-5W7TJV38` is an intentional exception to
the otherwise self-contained page: normal visits request
`https://www.googletagmanager.com/gtm.js?id=GTM-5W7TJV38`, while browsers
without JavaScript receive the corresponding `ns.html` iframe. The remote
container can execute tags and is therefore code outside the repository's
reviewed commit.

Ownership is split explicitly:

- ReviewSensei maintainers own the bootstrap, container ID, data-layer
  contract, privacy requirements, and repository changes.
- Google Tag Manager workspace administrators own container versions, tag
  configuration, publish permissions, and emergency pause/revert actions.
- The GitHub Pages workflow owns delivery of the reviewed bootstrap after a
  merge to `main`.

The browser-to-Google request may expose normal request metadata such as the
source IP address, user agent, referrer, and cookies, plus any additional data
collected by the published tags. The page must not put source code, diffs, prompts, review comments, credentials, or other sensitive ReviewSensei data in dataLayer. Container tags must follow the site's privacy notice and applicable consent requirements; adding a new data field or tag requires maintainer review in the GTM workspace and repository policy review.

Controls:

- `GTM-5W7TJV38` and both Google endpoints are literal, reviewed source
  values; no visitor or workflow input can select a container or script URL.
- The standard loader and its noscript fallback are the only integration in docs/site/index.html; additional collection is visible in the container's published tag configuration.
- Workspace access and publish permissions are limited to designated maintainers, and published container versions are retained for audit and rollback.
- Changes to the integration or its privacy/data-layer contract go through a
  normal PR and the existing Pages deployment workflow.

Rollback is code-only for the repository integration: revert the snippets in a reviewed PR, merge to main, and verify that the deployed page no longer requests the GTM endpoints. For an active incident, the GTM workspace owner
can pause the container or restore the last approved container version before
the Pages revert completes. No review-engine data migration is required.

## Publication boundary

The private development repository produces the public
malsabbagh/review-sensei through a reproducible publication pipeline. An exclusion manifest (`.publication/exclusions.json`) lists every internal-only file pattern with a documented reason. A commit-oriented publication audit
(`scripts/audit_publication.py`) resolves an explicit source commit and exact
Git tree, applies the exclusion manifest before reading blobs, rejects unsafe
publishable non-blob entries, scans publishable blobs for credentials, private
repository references, private-network endpoints, and unallowlisted identity
metadata, and writes a deterministic redacted report. The audit fails closed
without echoing matched values. `scripts/publish_public.py` exports the
approved commit's file set to the public repository and appends a provenance
ledger entry recording both SHAs and a mode-aware publishable tree hash. The hash covers sorted path, tracked Git mode, and blob-digest records, so a mode-only executable-bit change is a distinct publication identity. The
internal `publish` GitHub Actions
workflow gates the audit, dry-run, and sync behind maintainer approval; the
workflow and operator runbook are intentionally excluded from the public tree.

Deferred hosted review service: the hosted GitHub App architecture in ADR 0006
is superseded for now. The Cloudflare package is only an optional installation bootstrap ingress; customer Actions still own review execution and provider compute. A hosted review service would require a new ADR and a fresh issue set.

## OIDC installation-token broker

Optional OIDC brokers stay outside review logic. oidc.py verifies Actions identity; broker.py gates GitHubAppAuth. Keys stay managed; no diffs/provider output. Reject forks, missing/suspended installations, rate limits and failed evidence. Worker exchanges/upstreams stop at 25s/10s or earlier caller/control deadlines. Abort I/O; cache completed JWKS only. No POST replay; allowlisted diagnostics only, never secrets or remote text.

[Proposed ADR 0129](adr/archive/0129-bounded-pull-request-lookup-diagnostics.md) adds
optional bounded PR-lookup evidence to token-error responses and caller outcomes.
Status, failure class and requested capability remain observations; an optional
platform version UUID is absent without a genuine runtime binding. Source refs
are distinct from deployed identity. Existing request handling, accounting and retry semantics
stay unchanged, and historical missing evidence is not reconstructed.

```text
GitHub Actions OIDC id_token (audience=sts.reviewsensei.dev, id-token: write)
    -> OIDCBroker.exchange
        -> verify_oidc_token (issuer/audience/JWKS/RS256/exp/iat/nbf/claims)
        -> approved workflow identity + fork rejection
        -> installation mapping
        -> rate limit
        -> GitHubAppAuth.installation_token (repo-scoped, permission-checked)
        -> short-lived InstallationToken (no key/JWT in response)
        -> audit (non-secret metadata only)
```

## Issue-64 setup-v4 tagged publication architecture

The proposed [feedback mutation protocol](adr/archive/0073-authenticated-feedback-mutation-grants.md)
adds a distinct version-2 session grant. The Worker transiently reloads complete human sources to verify numeric actors, exact snapshot and selection digests; credentials and ledger records retain metadata and hashes. It does not receive
review diffs or provider responses. This grant alone cannot authenticate original
attempt accounting or authorize the disabled richer hosted queue route.

Setup-v4 separates the customer caller, public execution workflow, and issuance-only Worker:

```text
customer setup-v4 caller (operator-managed @v5 tag; all five opt-ins false)
    -> public reusable workflow
       -> trusted-base checkout and bounded diff
       -> PyPI package or executing-SHA public GitHub source fallback
       -> provider-selected cloud or local review/reply runtime
       -> typed result/reply validation
       -> Actions OIDC assertion
          -> Cloudflare POST /github/token
             -> exact @v5 ref + OIDC workflow SHA + installation resolution + metadata-scoped repository/fork checks
             -> hashed replay/rate Durable Object claim
             -> one least-privileged capability token
       -> App-authored exact-head review (COMMENT or eligible APPROVE), learning PR, or authorized reply
          -> temporary eyes reaction around each authorized provider turn
```

The App proposes only the stable caller, cleanup workflow and configuration.
The broker verifies GitHub's signed workflow ref and SHA. It never resolves live tags.
Setup uses provider secrets by name only and never reads their values.
The Worker must never persist source, diffs, prompts, review output, reply content, provider credentials, or installation-token values.
The broker ledger retains only hashed identities and bounded counters.
Existing source callers keep `@v6`. See [ADR 0176](adr/0176-stable-setup-and-oidc.md).

The generated caller is invocation-only: backend, model, endpoint, credential, and every `github.*` policy resolve from `.reviewsensei.yml` on the trusted policy commit, with REVIEWSENSEI_PROVIDER and REVIEWSENSEI_MODEL as the only product overrides. Local, cloud, and OpenRouter runtime jobs expose the
same operation matrix—automatic/manual review, review and learning publication,
optional artifacts, and bounded `@reviewsensei` replies—while retaining different
compute and egress boundaries. `local-ollama` uses the labelled self-hosted
Ollama runner; `cloud-ollama` uses the hosted Ollama Cloud lane; `openrouter`
uses the hosted OpenRouter lane for allowlisted models. Hosted reusable jobs
default to GitHub; an operator may select one validated trusted Linux label
through hosted_runner (ADR 0062), including read-only bootstrap. Local Ollama retains its existing label array. Backend, model and policy still
resolve from trusted configuration, not this infrastructure input.
Ordinary setup recognizes older setup-v4 callers and leaves them in place for manual migration.

Independent retained TrustedOpenRouterQualification evidence gates OpenRouter approval. Evaluation/runtime digests differ; profile/caller/old not-required proves nothing. Facts v2 keep provider provenance/bounded exact-head/result receipts. All finalizers require matching App-owned eligibility readback and configured authority rechecks. Legacy facts parse without exemption; other providers' new reviews retain policy.
Default CLI/hosted composition withholds until a trusted host explicitly wires
the evidence authority. See [the runtime boundary](openrouter-qualification.md#runtime-approval-boundary-115)
and [ADR 0083](adr/archive/0083-trusted-runtime-openrouter-qualification.md) for scope,
independent inputs and legacy recovery limits.

Live reports must bind actual requested routing-policy digest/base URL to selected target; missing bindings or changed suffix/endpoint refuse support creation/loading. Old reports parse but cannot newly authorize unbound live support; historical targets remain eligible. Runtime approval binding remains missing (ADR 0081).

The reusable workflow's `authoritative-preflight` job checks routing input
syntax: a positive pull-request number, repository name and positive numeric
repository ID. Its step is labeled **Check pull-request routing inputs (live
validation runs in lifecycle)**. The legacy job and step IDs remain unchanged
for check and output compatibility.
This job makes no live PR request and exports only the PR number; success does not authenticate title, draft state, current base/head or repository ownership.

The selected metered lifecycle subsequently authenticates live PR metadata,
source, policy and Actions writer before business mutation or provider work.
Review admission requires the exact base/head, matching repository identity,
open/non-draft state, a same-repository non-fork head and a title within its byte
bound. A PR can therefore pass routing and still fail lifecycle validation.
Routing success is not a review or approval eligibility result.

The v6 review job reports successful execution after it verifies the exact-head
finding review, the App's check and any policy-selected approval. Its recorded
`published_review_verdict` is 0 for clean, 1 for `auto-approve` required fixes
with a submitted change request and failing `ReviewSensei` check, and 2 for
either a verified reportable comment-bearing outcome (such as a
partial/incomplete review, human decision gate including open inline human
threads via `approval_human_thread_open`, withheld approval, or
`blocking`/`advisory` required fixes) paired with the policy-appropriate
`ReviewSensei` check, or a partial review with accepted coverage uncertainty /
mixed coverage paired with a verified native `APPROVED` verdict, a live
`COMMENTED` finding review, and a `success` check. Operational or integrity
failures (provider crash, stale head, missing/denied review or check write, or
unverified readback) leave `published_review_verdict` unset and fail the
Actions job. The local CLI keeps its 0/1/2 exit-code contract.

The automatic-review and GitHub-writes caller path defaults to automatic
approval. Review publication is one exact-head review, and
enforcement is one stable `ReviewSensei` check run bound to that head and to
its producing App (ADR 0057). A completed `auto-approve` or `blocking` review
publishes `failure` on the check when required fixes remain, `action_required`
when required human decisions remain without required fixes, and `success` when
all required fixes and required decisions are satisfied; `auto-approve` submits
`REQUEST_CHANGES` when required fixes remain and `COMMENT` otherwise, while
`blocking` publishes `failure` when
required fixes remain and stays COMMENT. advisory publishes neutral, stays COMMENT, and never fails the check. action_required covers a
partial, incomplete, or unpublished review in `auto-approve` and `blocking`,
and `cancelled` is a run that ended without a conclusion. A pending review
first writes `in_progress`, so an earlier conclusion on the same head cannot
stand for a review that has not finished. A repository administrator must mark the check required for it to gate merges in blocking mode; doctor reports the check identity and producing App. Checks: write is a scoped broker capability
(`check_publish`), so a missing permission leaves the check unpublished and
reports `check_capability_unavailable`; it does not prevent approval for an otherwise
eligible review. Repositories that require this check must grant the permission and broker capability for the merge gate to be enforced.

A shared deterministic finalizer then emits APPROVE only when an eligible exact-head PR has a complete, qualified review with no unresolved ReviewSensei root classified blocking. Non-blocking ReviewSensei roots and human threads may
remain open. Blocking or unclassified ReviewSensei roots, draft/closed/stale/
fork targets, App-authored PRs, and malformed or unavailable thread state
withhold approval or fail closed, and the withheld decision carries a bounded
diagnostic. The classification sweep asks only for bounded root data, is capped at 10 pages, and runs before a final PR preflight. The finalizer runs after
review publication and after the AI resolves a blocking root, and it re-reads
the persisted eligibility document instead of trusting a caller boolean. The existing `pull_requests: write` capability and per-head approval marker/idempotency boundary are shared, so approval adds no credential or persistence boundary; ReviewSensei never calls a merge endpoint or enables auto-merge.

Recorded-decision reconciliation discovers the complete bounded native thread
inventory before changing threads. Matching already-resolved roots are observed
without repeating mutation fences, so a resolved prefix cannot consume every
subsequent verification window. Unresolved-thread writes still recheck the root,
decision and live PR immediately before mutation. Final approval independently
rechecks current eligibility and thread state; resolved observations do not grant
coverage, waive missing decisions, or authorize stale source. Request and time
limits remain unchanged, and a later authenticated verification can continue
from durable decisions and the current native resolution state.

ADR 0059 permits validated partial analysis to cross the identity-bound checkpoint/publication boundary only with complete enumeration and evidence of reviewed work. The
same repository/PR/base/head/policy/configuration/result-digest checks apply to
first publication and crash recovery. Partial checkpoints charge one failed
attempt, preserve the last complete baseline, and do not increment completed
review counters or create convergence/no-progress markers. Successful transport
preserves the `partial` run outcome and approval/check limitations; incomplete
or wholly failed analysis remains fail-closed.

Reference: [ADR 0059](adr/0059-dependency-review-and-partial-publication.md).

[ADR 0060](adr/archive/0060-stale-baseline-full-review-recovery.md) permits bounded
fresh full analysis when a valid durable baseline loses incremental reuse
compatibility. The analysis attempt is deterministic for the exact current
base/head, configuration and context, so a same-head base change runs once. The prior baseline stays in trusted publication admission inputs; fallback findings retain human adjudication. Only a validated complete checkpoint replaces the baseline. Missing, malformed, foreign or future history stays blocked, and partial or failed work preserves the last complete baseline. Closed operational diagnostic tokens reach stderr and Actions summaries without requiring retained artifacts.

Issue #136 adds a versioned review-convergence policy (ADR 0046) that doctor
and plan can display. Issue #146 F7 (ADR 0055) makes merge-focused the runtime default and retires live legacy selection, so the policy is now bound into publication: operator modes run the blocker-admission evaluator before GitHub review events and comment rendering, and only historical legacy records keep the explicit finding blocking bit described above.
The approval choice is `github.reviews` in `.reviewsensei.yml`: `blocking`
publishes and enforces without ever approving, and `advisory` imposes no
ReviewSensei merge gate.

F1 of issue #146 adds an identity-bound `ReviewTransaction` handoff for
operator-ledger runs. Analysis reserves once, checkpoints the validated result
and increments the logical round once, then GitHub publication advances the
same durable transaction through pending, failed, or succeeded phases without
another provider call or counter increment. The result and ledger carry only bounded repository/PR/base/head, policy/configuration/evidence digests, reservation, generation, phase, and result-digest metadata; publication recomputes the trusted context before any broker or publisher write. Legacy and
no-ledger callers remain on their existing compatibility path until the later
issue #146 workflow/default slices.

Conversation turns are authorized before capability exchange or provider
execution. The reply capability adds an App-authored `eyes` reaction to the
source comment, the provider receives the already-bounded thread/diff/findings/
learnings context, and a `finally` cleanup removes the reaction after reply
publication or another terminal outcome. The validated reply may also carry an
explicit resolve decision. Only a ReviewSensei-authored inline root can be resolved; the publisher rechecks the exact head, performs a bounded GraphQL root-to-thread lookup, and confirms an idempotent resolveReviewThread result.
Issue comments, human roots, stale heads, and malformed or unavailable thread
responses remain unresolved. Reply markers still provide idempotency, so a
retry can reconcile an already-published response and finish a pending
resolution without creating a duplicate. After a successful AI resolution of a
blocking root, the adapter invokes the shared finalizer on the same exact head;
this avoids a second provider pass, synthetic commit, or Actions-dispatch
capability while preserving the normal approval gates.

Maintainer finding lookup distinguishes empty App `COMMENTED` review containers
from genuine legacy finding authority through bounded review-specific reads.
Only confirmed owned replies or a complete empty comment list permit fallback. Genuine top-level legacy findings retain their exact-head inventory authority. Unknown, malformed, conflicting or unreadable roots refuse fallback. The metadata walk retains one shared 10-request, 60-second bound.
Fetched candidate inventory is reused rather than read twice. Nonempty newer
records and other review states keep their existing fail-closed behavior; see the
amendment to [ADR 0050](adr/archive/0050-maintainer-disposition-and-handoff-status.md).

Pending `needs_human` findings follow the separate evidence-backed reassessment
path in [ADR 0061](adr/archive/0061-human-reply-reassessment.md). A new review records a
complete bounded inventory in its App eligibility document. An authorized explicit `@reviewsensei` explanation and validated provider assessment can refresh only the human flag for that exact base/head and result. Literal human/diff
citations establish provenance; the model supplies semantic judgment. Fresh
source authorization, latest persisted eligibility and all existing approval
gates are checked before approval. Legacy, incomplete, stale or unsupported
inventories keep withholding; no session baseline or cross-head disposition
changes. Supported resolution uses the existing review publication capability,
with the issue-reply token kept on conversation operations.

[ADR 0065](adr/archive/0065-complete-human-inventory-and-approval-retry.md) distinguishes
assessment identities from lifecycle concern fingerprints. Colliding concerns retain separate identities derived from their validated v1 comments; identical comments coalesce. Invalid or oversized inventories fail before
publication instead of silently disappearing. A missing legacy inventory or a
malformed latest authority record returns an actionable full-review error,
without generating ordinary chat. Published prose and short finding IDs do not
prove a complete inventory bound to the original result digest. Once a complete
inventory is durably reassessed, retries re-enter the existing exact-head
finalizer without another inference or reassessment review. All other eligibility
facts, current authorization, live thread checks and approval markers remain
authoritative.

Accepted replay binds complete immutable inventory, original result/facts, source identity and exact evidence. Resolutions may accumulate; changed source/evidence/authority forbids reuse. Revalidate full evidence; skip only durable resolved IDs. No inventory bypass or provider refill. Unbound old payloads need a new authorized mention (ADR 0061; [finite matrix](validation/large-lifecycle.md)).

The default reassessment path prioritizes the complete supplied current patches for validated
pending paths within the existing 12 KiB budget. Missing, conflicting or
oversized required evidence produces a deterministic acknowledgment and a
separate insufficient-evidence outcome, with no inference, review capability or
eligibility/approval mutation. Ordinary conversation selection remains unchanged.
Provider output rejection exposes a closed reason code without source or model
payload, and accepted decisions still require verbatim human and relevant current
diff evidence. The legacy service permits at most one fresh JSON-syntax correction
within the original resource tracker, provider token limit, 256 KiB per-request
prompt and 16 KiB per-response bounds. The application passes its existing tracker through preparation and both calls; counters and deadlines are never reset. Schema/citation rejection and provider transport/completion failures do not trigger this syntax correction. Safe parser diagnostics contain only fixed reason labels, numeric line/column/offset, response byte count, correction status and a closed budget reason. Raw output is neither echoed in the correction nor
logged. This does not add durable replay authority to the legacy path.

[ADR 0067](adr/archive/0067-shared-review-work-mechanics.md) introduces the opt-in
`advanced.review_work.mode: unified` mechanism. Both full discovery and human
reassessment use immutable snapshot-bound evidence, one deterministic rendered
request planner, and one executor for provider calls, retries and aggregate
budgets. Mode adapters retain distinct prompts and validators. Complete file groups are atomic for reassessment; exhaustive parsed hunks are permitted only for discovery. Publisher validation uses the original per-batch evidence map, without concatenating it into the bounded conversation diff field. Failed or unprocessed work retains pending findings and conservative coverage.

Hosted V6 unified discovery indexes eligible changed-file diffs from the
verified base and head. A batch may use this index for its bounded context
wave. The index identity binds recovery and cache reuse to its exact
evidence. Hunk coverage comes from the original primary batch assignments. See
[shared review work](shared-review-work.md).

For the installed v6 reply path, the workflow token rebuilds pending files'
complete diffs from the current immutable Git objects, with the same merge-base
and blob reader as ordinary v6 discovery.
The full rendered evidence map must fit one request.
The runner does not truncate it to a prefix or treat a mutable PR Files listing
as complete. The same per-path text supplies both the model input and citation
validation. See [ADR 0144](adr/0144-github-governed-recovery.md).

Unified reassessment permits one bounded structural correction per batch within
the shared retry/call allowance. Citation, rationale and reserved-marker failures
do not trigger semantic correction retries. Explicit cross-file requirements use
eligibility payload version `2.0` inside the recognized `eligibility:v1` envelope;
the facts remain v1. Upgraded readers accept v1 and v2, and a latest unsupported
record blocks older authority. Normal review publication continues writing v1. The work-policy digest extends transaction configuration only for opt-in runs.

Partial-result continuation also requires a persisted source-context identity at
the public `ReviewService.run` boundary. A domain-separated digest binds the full
request, effective stage/provider/model routing, review profile, work/resource
budgets, capabilities and incremental plan. The service checks it before planning
or reusing coverage, including when a direct API result has no transaction.
Continuation must verify full input scope; absent/changed scope refuses reuse.
Same-input serialized continuation works.
Nested chunk runs bind their aggregate to the outer request.
The digest remains separate from the frozen v1 content digest and existing
transaction fences, and consumes bytes under the original result ceiling. See
[ADR 0102](adr/archive/0102-bind-partial-continuation-to-review-input.md).

Unified review derives the default Decision allowance from the same
configured provider call limit as primary analysis. The Decision pass uses the
original run tracker and deadline. Effective limits enter the Decision policy
identity used for continuation and recovery. [ADR 0124](adr/archive/0124-review-engine-decision-providers.md)
Standalone `ollama-cli` review and native Decision independently select their
models. The CLI transport uses the selected executable and loopback daemon.
Decision validates System One probabilities and binds the returned model to the
request. Hosted V6 uses its existing API routes. See
[ADR 0174](adr/0174-configurable-ollama-cli-routing.md).

Closed context requests permit one host-validated joint or discovery wave using
the same planner and tracker. Broader discovery uses configured full-review policy and its normal publisher; the merged eligibility retains exact prior findings, blockers, coverage and qualification. Source reply, latest authority
and base/head fence mutations, and result replay preserves persisted concerns.
Explicit opt-ins expose a private HMAC-authenticated v2 receipt store; admission
is saved before dispatch and restored without resetting calls or deadlines. Artifacts retain normalized receipts and exact evidence only under diagnostics policy, with bounded size/count/expiry and current semantic validation. See
[shared work operations](shared-review-work.md) for CLI and retention controls.
The reusable workflow serializes provider work per PR across full/reply/command
modes and backends without cancelling active siblings; GitHub's single pending
slot can replace queued work, which cannot clear a pending finding.

The offline pinned-reader gate, `scripts/check_review_reader_compatibility.py`,
uses the immutable published v0.6.16 source. That reader refuses richer eligibility and opt-in transaction contexts, but skips session comments exceeding its 16 KiB ceiling. Upgraded readers treat oversized trusted terminal markers as unreadable authority and prohibit initialization. Expanded writers require quiescing older readers/writers; rollback retains upgraded readers rather than resetting state.

This architecture preserves the provider-neutral core: GitHub transport,
Actions OIDC, broker capabilities, setup lifecycle, publication markers, and
conversation authorization remain under `src/review_sensei/hosting/github/`
or `deploy/cloudflare/`.

### Learning publication lifecycle (Issue #97)

Learning publication reconciles hosting state. Before every mutation, reread the source PR's numeric repository id, PR number, head SHA and default base head. Discover open PRs by stable `(repository id, PR number)` marker; prove generated trees from immutable Git objects. Batch digests identify pending content only. Refresh with a provenance-bearing commit parented by H (also R if the default advanced), then update with `force: false`. Create a new generation only after its predecessor merged; create its branch at the final commit, leaving bounded recoverable orphans on interruption. Metadata is limited to source link, one sanitized source-title line, reviewed head, proposal summaries, approval warning and exact marker. Title/body hashes and commit-bound source-title rendering prevent overwriting manual edits. Accept source-title changes only after a bounded authoritative GitHub issue-timeline read proves the old-to-current rename chain: strictly chronological created_at values after the candidate draft's immutable created_at. Self-consistent PR title/body cannot prove ownership. Revalidate candidate state after discovery and before every Git-object/ref mutation; close/merge races write nothing. Historical discovery caps at 1,000 PRs, initially 20 complete PRs/page. On typed response-size failure, retry at the same item offset with 10, then 5, then 1 PR/page, without duplicates/skips or exceeding the 512 KiB response cap. Oversized single-item, overfull or pagination-incomplete pages fail closed. ADR 0026 and learning publisher specify complete candidate precedence/recovery.

## Ownership, licensing, and commercial boundary

Copyright licensing, trademark usage, and the Community / official-ops /
prospective commercial boundary are documented in
[`docs/ownership-and-licensing.md`](ownership-and-licensing.md),
[`TRADEMARKS.md`](../TRADEMARKS.md), and
[ADR 0040](adr/0040-community-managed-enterprise-boundary.md). Public
App/broker source remains MIT; official channel control does not reclassify
that source as proprietary. Package identities and runtime contracts are
unchanged by that documentation.

Authenticated abandoned analysis recovery is described in
[ADR 0063](adr/archive/0063-authenticated-reservation-recovery.md). The broker can bind a
held reservation to its OIDC run. `@reviewsensei review continue` requires live Actions
completion evidence before reclaiming analysis, including a constrained origin
proof for older PR-triggered runs. Recovery preserves session budgets and saved
publication work; cooperating command/review jobs serialize the comment write.

Complete review evidence now uses the lossless inline contract proposed in
ADR 0072. Small baseline and human inventories retain their legacy JSON shape; larger inventories share a bounded canonical JSON/zlib/base64 reader. The existing authenticated ledger atomically
binds the full baseline and preserves its lifecycle reserve. Human eligibility
version 3 stores immutable full prose separately from the mutable resolution
list and reserves room for every possible resolution. Whole inventories are
independent of provider batches. Capacity failure carries an exact-result-bound
`persistence_status` and `baseline_capacity_exceeded` outcome; it withholds
approval while reporting analysis coverage accurately. All shared readers must be upgraded before richer writes; rollback readers fail closed on those records. Representative capacity and retained-state measurements are recorded in the ADR: fifty varied findings fit the baseline and resolution-growth contracts; larger or more verbose inventories can still exceed inline bounds. Full finding
text is budgeted separately from the input overview, while the framed review
body remains bounded to 65,536 bytes.

Reference: [ADR 0072](adr/archive/0072-lossless-inline-review-evidence.md).

Only confirmed archives enable narrative excerpts; all finding prose and authority stay intact.
Complete-profile fitting can use a labelled UTF-8 provider-narrative excerpt
with digest and links to the complete original transaction-bound result parts.
The original result stays unchanged, and all confirmation reads share the
current caller budget. The final frame includes links and future disposition
reserves within its existing ceiling. Unconfirmed carriers prevent this fallback.
See [ADR 0113](adr/archive/0113-archive-backed-provider-narrative-excerpts.md).

### Explicit incomplete-review reanalysis

An explicit hosted rescan authenticates the human event and latest incomplete
App publication before reserving fresh analysis on an unchanged head. Session
replay watermarks and bounded receipts distinguish this request from ordinary
snapshot duplicates while retaining the existing per-head failure budget and
current-head fences. Both reusable workflow provider lanes pass `--rescan` for
manual dispatches and issue-comment review requests. Publication recognizes
receipt-bound transactions and preserves all approval and coverage gates.
The caller and package recognize a bounded standalone rescan command, rather
than treating a mention plus a keyword anywhere in prose as authority. Current
CLI/web setup generators share that grammar; exact frozen prior caller bytes
permit managed upgrades while operator edits fail closed. See
[ADR 0080](adr/archive/0080-explicit-incomplete-review-rescans.md).

ConversationService.reply uses generic execution and optional original ResourceBudgetTracker: retain time/calls/aggregate prompt/output across transport retries and one JSON/non-object correction under bounded defaults; no semantic correction. GitHub tracks before context preparation through operation entry/generation. Expiry/exhaustion/cancellation forbid publication. Adapters get remaining deadline/configured output cap; no backend policy.

## Bounded hosted history readers

Hosted REST lists and review-thread GraphQL queries use adaptive page sizes
within their existing read, item and response-byte limits. Prepaid ledger plans
fix the selected fence size before activation. The retry rules and finite
qualification matrix are in [ADR 0096](adr/archive/0096-bounded-hosted-history-readers.md)
and [hosted history acceptance](validation/hosted-history-readers.md).

Same-operation inventory handoff must retain budget/transport/token/scope, fresh complete intent/parts reads and fresh ledger/Bot/PR/root/index/full-prose fences. Canonical admission is evidence only (ADR 0098).

Restored handles bind operation/inventory/source, original clock/charges and time/generation/expiry/rollback limits. No replay reexecution, unknown-work publication, CLI/grant activation or broker funding (ADR 0086).

The explicit `ConversationPublisher.prepare_selected_assessment_context` API
routes selectors into the existing complete finding/evidence/source composition
instead of loading unused generic discussion context. Its compact report path
uses exact owned POST-ID readback followed by the complete report scan; the
ordinary conversation route remains available. See
[Proposed ADR 0087](adr/archive/0087-selected-assessment-context-and-owned-page-readback.md).

Worker bounds are independent; receipts never refund caller POSTs or grant authority. Reject redirects and mismatched receipts; isolate requests (ADR 0111).

admit_with_tail joins reservation/admission; owned readback precedes inference (ADR 0090).

Opt-in partitioned publication binds independent result/snapshot/policy/config/producer, original budget/conditional generation/owned numeric readback. Fresh scans verify all prose; partial roots keep links/capacity/full-ID status. Local replay only; default routes/all-resolved approval unqualified (ADR 0089).

Hosted media reconstruction uses the exact-result finding index at each matching
instance and lifecycle for admission classifications. Serialized model proposals
remain audit evidence; missing or conflicting index authority leaves their
blocking fence active. Human resolution comes from the matching resolution
inventory. Coverage, receipts and current approval fences remain independent.

Hosted-only reuse requires core-input proof and per-package signed provenance (ADR 0105).

### Durable maintainer decision recovery (unreleased)

[ADR0106](adr/archive/0106-durable-decision-snapshots-and-metadata-phases.md) describes
exclusive authenticated decision snapshots and explicit analysis metadata phases.
They preserve full audit records and current authority while keeping request,
codec and storage limits. See [the recovery protocol](approval-recovery.md)
for supported commands and version applicability.

Explicit remaining-coverage admission and checkpoint accounting are specified in
[Proposed ADR 0107](adr/archive/0107-bounded-remaining-coverage.md). Productive windows
keep their partial status and independent approval obligations. Strict progress
receipts affect checkpoint accounting.


### Inactive publication selection handoff (PR392)

The pure selector can freeze an optional `ReviewResult.publication_selection`
before accepted-result retention. The closed record binds the independent
source result, trusted admission criteria, policy, exact occupancy and selected
result projection to an ordered create/reuse/reopen intent. It excludes
unselected candidate queue. Its explicit digest domain includes every handoff
byte, while historical results without the field keep their previous digest.
Cold accepted-operation replay preserves these intents without selection or reads.

Both ordinary and partitioned publishers reject this inactive record before
network or host effects. Plans containing creates or zero actions are inactive.
The occupancy digest authenticates no state on its own: an independent complete
host inventory and original criteria remain required. A contingent reservation
records count liability, not authority to reopen. Native revision/readback,
reopening proof, numeric capacity certification and activation remain unfinished.
See the proposed [ADR 0119](adr/archive/0119-high-signal-review-verdict.md).

Never execute inactive selection.


Hosted commands use ordinary module imports with explicit compatibility re-exports.
Their finite existing engine CLI helper dependency is qualified at invocation time,
so late patches and local GitHub constructor lookup remain effective. Both command
modules receive normal Ruff/mypy checks.
Engine/hosted dependency direction stays unchanged.
No new public core helper API is created (ADR 0078).


The native oracle uses the core distribution.
Intel qualification inspects collected files and the embedded PyInstaller module
inventory to reject hosted runtime and cryptography packages, while preserving
ordinary TLS libraries, trigger-shim compatibility and native parity (ADR 0078).
A missing or malformed inventory cannot establish the engine boundary.

Opt-in aggregate review triage is described in [review decisions](review-decisions.md)
and proposed [ADR 0124](adr/archive/0124-review-engine-decision-providers.md).


## Check projection receipts are not artifact authority

Ordinary, replayed and explicit partitioned publishers bind check observations to
immutable numeric repository/PR, base/head and result identity. A successful native
response survives optional observation failure without duplicate dispatch; later
approval is held for that invocation. The projection receipt expressly does not
evaluate durable authority. See [ADR 0134](adr/archive/0134-bounded-active-findings-and-artifact-authority.md).


## Durable finding inventory at the session boundary

The bounded lifecycle candidate persists complete immutable finding criteria,
active/contingent slots, location and native-thread bindings, coverage and native
intent/receipt history beneath the independently selected session root. Fresh
application processes reconstruct this state from authenticated inline or
partitioned evidence instead of reconstructing authority from reduced baseline
history. Complete producer, reader, publication and terminal-accounting
qualification remains pending for the final exact candidate.

Explicit local legacy sessions continue their established human-inventory path
when they have no lifecycle reference or cached lifecycle/native/trust state and
have not selected hosted-ledger, active-window or drift enrollment. This is not
migration of an incomplete enrolled session: missing authenticated lifecycle
state on an enrolled path still produces a handoff, preserving original
reservations, uncertainty and review-round counters.

Historical quarantine origins have a separate versioned v3 source contract. An
authenticated original record binds complete immutable criteria and fresh
carrier/native-publication readback; a historical record is not fabricated
current-root authority. Unsupported shared-base dependencies and missing native
proof remain held. These changes add no census, storage allowance, activation
or historical settlement. See
[ADR 0134](adr/archive/0134-bounded-active-findings-and-artifact-authority.md).

### Candidate epoch contention preserves durable evidence

On failure, revoke own grant only; preserve shared epochs.
Partial epochs stay held, not reset. Independent-process tests cover winner
preservation and post-persistence failure, not deployed all-writer containment.
The contained-writer candidate remains disabled. See [ADR 0132](adr/archive/0132-writer-fencing-and-unstarted-action-recovery.md).

### Deterministic delivery-integrity assessment

Optional delivery-integrity assessment evaluates an explicit
`sensei.review.integrity-input/1.0` contract against an exact base/head-pinned
Git diff-tree inventory (`sensei.review.diff-tree-inventory/1.0`), untrusted
claims, and independently verified native CI, QA `verify-export`
(`sensei.qa/2.0` + `sensei.code.build-receipt/1.0`), native ReviewSensei
(`sensei.review/1.0`), and optional passive P-Stack `prove-it-works` receipts.
The assessment emits `sensei.review.delivery-assessment/1.0` and
`sensei.review.stage-receipt/1.0` with zero network calls, zero model calls,
and zero cross-package execution into Code or QA. Approval eligibility
requires `verdict == "supported"`, zero blocking findings, and a verified
native ReviewSensei review receipt distinct from CI. See
[delivery integrity documentation](delivery-integrity.md) and
[ADR 0166](adr/0166-delivery-integrity-assessment.md).
